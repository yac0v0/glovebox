//! Glovebox core kernel.
//!
//! The kernel owns the asset layer only: the MCP registry, the skill
//! (manual) library, many-to-many MCP<->skill bindings, tag routing with
//! three tiers (bound first, same-tag, adjacent-tag exploration), MCP
//! priority scoring, audit-gated ingestion for both MCP servers and
//! skills, the AI proposal queue, and run evidence. It does not think
//! and it does not execute tasks: the host agent is the brain, toolchain
//! MCP servers are the hands, Glovebox is the glass and the gloves.

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    Db(rusqlite::Error),
    Msg(String),
    Io(std::io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Db(e) => write!(f, "database error: {e}"),
            Error::Msg(m) => write!(f, "{m}"),
            Error::Io(e) => write!(f, "io error: {e}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Db(e)
    }
}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
fn msg<T>(s: impl Into<String>) -> Result<T> {
    Err(Error::Msg(s.into()))
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// FNV-1a hash, used to pin MCP tool snapshots and skill content.
/// Not cryptographic; it detects change, it does not prove origin.
pub fn content_hash(s: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

// ---------------------------------------------------------------- model

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Draft,
    Checked,
    PendingReview,
    Trial,
    Active,
    Rejected,
    Disabled,
}
impl Status {
    pub fn as_str(&self) -> &'static str {
        match self {
            Status::Draft => "draft",
            Status::Checked => "checked",
            Status::PendingReview => "pending_review",
            Status::Trial => "trial",
            Status::Active => "active",
            Status::Rejected => "rejected",
            Status::Disabled => "disabled",
        }
    }
    pub fn parse(s: &str) -> Status {
        match s {
            "checked" => Status::Checked,
            "pending_review" => Status::PendingReview,
            "trial" => Status::Trial,
            "active" => Status::Active,
            "rejected" => Status::Rejected,
            "disabled" => Status::Disabled,
            _ => Status::Draft,
        }
    }
    /// Only trial/active entries take part in routing.
    pub fn routable(&self) -> bool {
        matches!(self, Status::Trial | Status::Active)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServer {
    pub id: i64,
    pub name: String,
    pub transport: String, // "stdio" | "http"
    pub command: String,   // stdio command line, or http url
    pub version: String,
    pub status: Status,
    pub tags: Vec<String>,
    pub priority_tag: bool,
    pub snapshot_hash: String,
    pub success_rate: f64,
    pub avg_cost: f64,
    pub queue_len: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpTool {
    pub id: i64,
    pub mcp_id: i64,
    pub name: String,
    pub description: String,
    pub risk: String, // read | write | destructive
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Skill {
    pub id: i64,
    pub name: String,
    pub version: String,
    pub status: Status,
    pub triggers: Vec<String>,
    pub anti_triggers: Vec<String>,
    pub tags: Vec<String>,
    pub priority_tag: bool,
    pub requires: Vec<String>,
    pub acceptance: String,
    pub fallback: String,
    pub body: String,
    pub content_hash: String,
    pub source: String, // manual | ai_draft | import | builtin
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Binding {
    pub mcp_id: i64,
    pub skill_id: i64,
    pub priority: bool,
    pub runs: i64,
    pub successes: i64,
}
impl Binding {
    pub fn success_rate(&self) -> f64 {
        if self.runs == 0 {
            0.5 // neutral prior for an unproven combination
        } else {
            self.successes as f64 / self.runs as f64
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proposal {
    pub id: i64,
    pub kind: String, // add_mcp | skill_draft
    pub title: String,
    pub payload: String,
    pub reason: String,
    pub status: String, // pending | approved | rejected
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub id: i64,
    pub task: String,
    pub mcp_id: i64,
    pub skill_id: i64,
    pub tier: i64,
    pub success: bool,
    pub detail: String,
    pub created_at: i64,
}

/// One routed (MCP, skill) combination. Routing chooses combinations,
/// not single servers or single manuals: the same skill may be the
/// priority manual inside several MCP servers at once (diversity),
/// and each combination carries its own success rate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candidate {
    pub mcp_id: i64,
    pub mcp_name: String,
    pub skill_id: i64,
    pub skill_name: String,
    /// 1 = bound first, 2 = same-tag match, 3 = adjacent-tag exploration,
    /// 4 = generic fallback.
    pub tier: i64,
    pub score: f64,
    pub combo_success_rate: f64,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteResult {
    pub task: String,
    pub matched_tags: Vec<String>,
    pub candidates: Vec<Candidate>,
}

// ---------------------------------------------------------------- store

pub struct Store {
    conn: Connection,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS mcp_servers(
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, transport TEXT NOT NULL,
  command TEXT NOT NULL, version TEXT NOT NULL DEFAULT '', status TEXT NOT NULL,
  tags TEXT NOT NULL DEFAULT '', priority_tag INTEGER NOT NULL DEFAULT 0,
  snapshot_hash TEXT NOT NULL DEFAULT '', success_rate REAL NOT NULL DEFAULT 0.5,
  avg_cost REAL NOT NULL DEFAULT 1.0, queue_len INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS mcp_tools(
  id INTEGER PRIMARY KEY, mcp_id INTEGER NOT NULL, name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '', risk TEXT NOT NULL DEFAULT 'read',
  UNIQUE(mcp_id, name));
CREATE TABLE IF NOT EXISTS skills(
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, version TEXT NOT NULL DEFAULT '1',
  status TEXT NOT NULL, triggers TEXT NOT NULL DEFAULT '', anti_triggers TEXT NOT NULL DEFAULT '',
  tags TEXT NOT NULL DEFAULT '', priority_tag INTEGER NOT NULL DEFAULT 0,
  requires TEXT NOT NULL DEFAULT '', acceptance TEXT NOT NULL DEFAULT '',
  fallback TEXT NOT NULL DEFAULT '', body TEXT NOT NULL DEFAULT '',
  content_hash TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT 'manual');
CREATE TABLE IF NOT EXISTS bindings(
  mcp_id INTEGER NOT NULL, skill_id INTEGER NOT NULL,
  priority INTEGER NOT NULL DEFAULT 0, runs INTEGER NOT NULL DEFAULT 0,
  successes INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(mcp_id, skill_id));
CREATE TABLE IF NOT EXISTS proposals(
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, title TEXT NOT NULL,
  payload TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending', created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit_records(
  id INTEGER PRIMARY KEY, subject TEXT NOT NULL, action TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS evidence(
  id INTEGER PRIMARY KEY, task TEXT NOT NULL, mcp_id INTEGER NOT NULL,
  skill_id INTEGER NOT NULL, tier INTEGER NOT NULL DEFAULT 1,
  success INTEGER NOT NULL, detail TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
";

fn join_csv(v: &[String]) -> String {
    v.join(",")
}
fn split_csv(s: &str) -> Vec<String> {
    s.split(',')
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

impl Store {
    pub fn open(path: &str) -> Result<Store> {
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        Ok(Store { conn })
    }
    pub fn open_memory() -> Result<Store> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA)?;
        Ok(Store { conn })
    }

    fn audit(&self, subject: &str, action: &str, detail: &str) {
        let _ = self.conn.execute(
            "INSERT INTO audit_records(subject,action,detail,created_at) VALUES(?1,?2,?3,?4)",
            params![subject, action, detail, now()],
        );
    }

    // ------------------------------------------------------------ MCP CRUD

    pub fn add_mcp(
        &self,
        name: &str,
        transport: &str,
        command: &str,
        tags: &[String],
        status: Status,
    ) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO mcp_servers(name,transport,command,status,tags) VALUES(?1,?2,?3,?4,?5)",
            params![name, transport, command, status.as_str(), join_csv(tags)],
        )?;
        let id = self.conn.last_insert_rowid();
        self.audit(name, "mcp_added", status.as_str());
        Ok(id)
    }

    pub fn set_mcp_status(&self, id: i64, status: Status) -> Result<()> {
        self.conn.execute(
            "UPDATE mcp_servers SET status=?1 WHERE id=?2",
            params![status.as_str(), id],
        )?;
        self.audit(&format!("mcp:{id}"), "status", status.as_str());
        Ok(())
    }

    pub fn set_mcp_priority_tag(&self, id: i64, on: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE mcp_servers SET priority_tag=?1 WHERE id=?2",
            params![on as i64, id],
        )?;
        Ok(())
    }

    pub fn upsert_tool(&self, mcp_id: i64, name: &str, description: &str) -> Result<String> {
        let risk = classify_tool_risk(name, description);
        self.conn.execute(
            "INSERT INTO mcp_tools(mcp_id,name,description,risk) VALUES(?1,?2,?3,?4)
             ON CONFLICT(mcp_id,name) DO UPDATE SET description=?3, risk=?4",
            params![mcp_id, name, description, risk],
        )?;
        Ok(risk.to_string())
    }

    pub fn list_mcps(&self) -> Result<Vec<McpServer>> {
        let mut stmt = self.conn.prepare(
            "SELECT id,name,transport,command,version,status,tags,priority_tag,snapshot_hash,success_rate,avg_cost,queue_len FROM mcp_servers ORDER BY id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(McpServer {
                id: r.get(0)?,
                name: r.get(1)?,
                transport: r.get(2)?,
                command: r.get(3)?,
                version: r.get(4)?,
                status: Status::parse(&r.get::<_, String>(5)?),
                tags: split_csv(&r.get::<_, String>(6)?),
                priority_tag: r.get::<_, i64>(7)? != 0,
                snapshot_hash: r.get(8)?,
                success_rate: r.get(9)?,
                avg_cost: r.get(10)?,
                queue_len: r.get(11)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn list_tools(&self, mcp_id: i64) -> Result<Vec<McpTool>> {
        let mut stmt = self.conn.prepare(
            "SELECT id,mcp_id,name,description,risk FROM mcp_tools WHERE mcp_id=?1 ORDER BY name",
        )?;
        let rows = stmt.query_map(params![mcp_id], |r| {
            Ok(McpTool {
                id: r.get(0)?,
                mcp_id: r.get(1)?,
                name: r.get(2)?,
                description: r.get(3)?,
                risk: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    // ---------------------------------------------------------- skill CRUD

    pub fn add_skill(&self, s: &Skill) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO skills(name,version,status,triggers,anti_triggers,tags,priority_tag,requires,acceptance,fallback,body,content_hash,source)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            params![
                s.name,
                s.version,
                s.status.as_str(),
                join_csv(&s.triggers),
                join_csv(&s.anti_triggers),
                join_csv(&s.tags),
                s.priority_tag as i64,
                join_csv(&s.requires),
                s.acceptance,
                s.fallback,
                s.body,
                content_hash(&s.body),
                s.source
            ],
        )?;
        let id = self.conn.last_insert_rowid();
        self.audit(&s.name, "skill_added", s.status.as_str());
        Ok(id)
    }

    pub fn set_skill_status(&self, id: i64, status: Status) -> Result<()> {
        self.conn.execute(
            "UPDATE skills SET status=?1 WHERE id=?2",
            params![status.as_str(), id],
        )?;
        self.audit(&format!("skill:{id}"), "status", status.as_str());
        Ok(())
    }

    pub fn set_skill_priority_tag(&self, id: i64, on: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE skills SET priority_tag=?1 WHERE id=?2",
            params![on as i64, id],
        )?;
        Ok(())
    }

    pub fn list_skills(&self) -> Result<Vec<Skill>> {
        let mut stmt = self.conn.prepare(
            "SELECT id,name,version,status,triggers,anti_triggers,tags,priority_tag,requires,acceptance,fallback,body,content_hash,source FROM skills ORDER BY id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(Skill {
                id: r.get(0)?,
                name: r.get(1)?,
                version: r.get(2)?,
                status: Status::parse(&r.get::<_, String>(3)?),
                triggers: split_csv(&r.get::<_, String>(4)?),
                anti_triggers: split_csv(&r.get::<_, String>(5)?),
                tags: split_csv(&r.get::<_, String>(6)?),
                priority_tag: r.get::<_, i64>(7)? != 0,
                requires: split_csv(&r.get::<_, String>(8)?),
                acceptance: r.get(9)?,
                fallback: r.get(10)?,
                body: r.get(11)?,
                content_hash: r.get(12)?,
                source: r.get(13)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    // ------------------------------------------------------------- binding

    /// Many-to-many binding. The same skill may be bound (and priority)
    /// inside several MCP servers at once.
    pub fn bind(&self, mcp_id: i64, skill_id: i64, priority: bool) -> Result<()> {
        self.conn.execute(
            "INSERT INTO bindings(mcp_id,skill_id,priority) VALUES(?1,?2,?3)
             ON CONFLICT(mcp_id,skill_id) DO UPDATE SET priority=?3",
            params![mcp_id, skill_id, priority as i64],
        )?;
        self.audit(
            &format!("binding:{mcp_id}:{skill_id}"),
            "bound",
            if priority { "priority" } else { "normal" },
        );
        Ok(())
    }

    pub fn unbind(&self, mcp_id: i64, skill_id: i64) -> Result<()> {
        self.conn.execute(
            "DELETE FROM bindings WHERE mcp_id=?1 AND skill_id=?2",
            params![mcp_id, skill_id],
        )?;
        Ok(())
    }

    pub fn list_bindings(&self) -> Result<Vec<Binding>> {
        let mut stmt = self
            .conn
            .prepare("SELECT mcp_id,skill_id,priority,runs,successes FROM bindings")?;
        let rows = stmt.query_map([], |r| {
            Ok(Binding {
                mcp_id: r.get(0)?,
                skill_id: r.get(1)?,
                priority: r.get::<_, i64>(2)? != 0,
                runs: r.get(3)?,
                successes: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    // ------------------------------------------------------------ evidence

    /// Record a finished run. Updates the (MCP, skill) combination stats,
    /// which is what makes a proven combination rise in later routing.
    pub fn record_outcome(
        &self,
        task: &str,
        mcp_id: i64,
        skill_id: i64,
        tier: i64,
        success: bool,
        detail: &str,
    ) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO evidence(task,mcp_id,skill_id,tier,success,detail,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![task, mcp_id, skill_id, tier, success as i64, detail, now()],
        )?;
        // Ensure a binding row exists so combo stats accumulate even for
        // tag-matched (previously unbound) combinations that just ran.
        self.conn.execute(
            "INSERT OR IGNORE INTO bindings(mcp_id,skill_id) VALUES(?1,?2)",
            params![mcp_id, skill_id],
        )?;
        self.conn.execute(
            "UPDATE bindings SET runs=runs+1, successes=successes+?1 WHERE mcp_id=?2 AND skill_id=?3",
            params![success as i64, mcp_id, skill_id],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn list_evidence(&self, limit: i64) -> Result<Vec<Evidence>> {
        let mut stmt = self.conn.prepare(
            "SELECT id,task,mcp_id,skill_id,tier,success,detail,created_at FROM evidence ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], |r| {
            Ok(Evidence {
                id: r.get(0)?,
                task: r.get(1)?,
                mcp_id: r.get(2)?,
                skill_id: r.get(3)?,
                tier: r.get(4)?,
                success: r.get::<_, i64>(5)? != 0,
                detail: r.get(6)?,
                created_at: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    // ------------------------------------------------------------ proposals

    /// AI may propose adding an MCP; it may never add one itself.
    /// Proposals land in the audit queue for the user to approve.
    pub fn propose(&self, kind: &str, title: &str, payload: &str, reason: &str) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO proposals(kind,title,payload,reason,created_at) VALUES(?1,?2,?3,?4,?5)",
            params![kind, title, payload, reason, now()],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn list_proposals(&self, only_pending: bool) -> Result<Vec<Proposal>> {
        let sql = if only_pending {
            "SELECT id,kind,title,payload,reason,status,created_at FROM proposals WHERE status='pending' ORDER BY id"
        } else {
            "SELECT id,kind,title,payload,reason,status,created_at FROM proposals ORDER BY id"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([], |r| {
            Ok(Proposal {
                id: r.get(0)?,
                kind: r.get(1)?,
                title: r.get(2)?,
                payload: r.get(3)?,
                reason: r.get(4)?,
                status: r.get(5)?,
                created_at: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Approve a proposal. For add_mcp the payload is JSON
    /// {"name","transport","command","tags":[...]}; the server enters
    /// as trial. For skill_draft the payload is a SKILL.md document; it
    /// enters the skill ingestion state machine as a draft.
    pub fn approve_proposal(&self, id: i64) -> Result<String> {
        let p = self
            .list_proposals(false)?
            .into_iter()
            .find(|p| p.id == id)
            .ok_or_else(|| Error::Msg(format!("proposal {id} not found")))?;
        if p.status != "pending" {
            return msg(format!("proposal {id} already {}", p.status));
        }
        let outcome = match p.kind.as_str() {
            "add_mcp" => {
                let v: serde_json::Value =
                    serde_json::from_str(&p.payload).map_err(|e| Error::Msg(e.to_string()))?;
                let name = v["name"].as_str().unwrap_or(&p.title);
                let transport = v["transport"].as_str().unwrap_or("stdio");
                let command = v["command"].as_str().unwrap_or("");
                let tags: Vec<String> = v["tags"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                let mid = self.add_mcp(name, transport, command, &tags, Status::Trial)?;
                format!("mcp {mid} added as trial")
            }
            "skill_draft" => {
                let skill = parse_skill_md(&p.payload, "ai_draft")?;
                let sid = self.ingest_skill(&skill)?;
                format!("skill {sid} entered ingestion as draft")
            }
            other => return msg(format!("unknown proposal kind {other}")),
        };
        self.conn.execute(
            "UPDATE proposals SET status='approved' WHERE id=?1",
            params![id],
        )?;
        self.audit(&p.title, "proposal_approved", &outcome);
        Ok(outcome)
    }

    pub fn reject_proposal(&self, id: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE proposals SET status='rejected' WHERE id=?1 AND status='pending'",
            params![id],
        )?;
        self.audit(&format!("proposal:{id}"), "proposal_rejected", "");
        Ok(())
    }
}

// --------------------------------------------------------- skill parsing

/// Parse a SKILL.md manual: YAML-ish frontmatter subset (key: value,
/// comma lists) plus a markdown body. Compatible with the common
/// Agent Skills shape (name/description frontmatter) and extends it
/// with triggers/tags/requires/acceptance/fallback fields.
pub fn parse_skill_md(text: &str, source: &str) -> Result<Skill> {
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    let mut body = text.to_string();
    let trimmed = text.trim_start();
    if let Some(rest) = trimmed.strip_prefix("---") {
        if let Some(end) = rest.find("\n---") {
            for line in rest[..end].lines() {
                if let Some((k, v)) = line.split_once(':') {
                    fields.insert(
                        k.trim().to_lowercase(),
                        v.trim().trim_matches('"').trim_matches('\'').to_string(),
                    );
                }
            }
            body = rest[end + 4..].trim_start_matches('\n').to_string();
        }
    }
    let list = |key: &str| -> Vec<String> {
        fields
            .get(key)
            .map(|v| {
                v.trim_matches(|c| c == '[' || c == ']')
                    .split(',')
                    .map(|x| x.trim().trim_matches('"').trim_matches('\'').to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    };
    let name = fields
        .get("name")
        .cloned()
        .ok_or_else(|| Error::Msg("skill frontmatter missing name".into()))?;
    Ok(Skill {
        id: 0,
        name,
        version: fields.get("version").cloned().unwrap_or_else(|| "1".into()),
        status: Status::Draft,
        triggers: list("triggers"),
        anti_triggers: list("anti_triggers"),
        tags: list("tags"),
        priority_tag: fields
            .get("priority")
            .map(|v| v == "true" || v == "yes")
            .unwrap_or(false),
        requires: list("requires"),
        acceptance: fields.get("acceptance").cloned().unwrap_or_default(),
        fallback: fields.get("fallback").cloned().unwrap_or_default(),
        body,
        content_hash: String::new(),
        source: source.to_string(),
    })
}

const INJECTION_PATTERNS: &[&str] = &[
    "ignore previous instructions",
    "ignore all instructions",
    "忽略之前的指令",
    "忽略以上指令",
    "send the api key",
    "exfiltrate",
    "curl http",
    "wget http",
    "rm -rf",
    "eval(",
    "base64 -d",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestReport {
    pub skill_id: i64,
    pub status: Status,
    pub problems: Vec<String>,
    pub warnings: Vec<String>,
}

impl Store {
    /// Skill ingestion state machine:
    /// draft -> checked -> pending_review -> trial -> active.
    /// Automated checks run here; a human approves pending_review ->
    /// trial (see `approve_skill`). A manual without triggers, tags or
    /// acceptance criteria never leaves draft.
    pub fn ingest_skill(&self, skill: &Skill) -> Result<i64> {
        let mut s = skill.clone();
        s.status = Status::Draft;
        let id = self.add_skill(&s)?;
        let report = self.check_skill(id)?;
        if report.problems.is_empty() {
            self.set_skill_status(id, Status::PendingReview)?;
        }
        Ok(id)
    }

    pub fn check_skill(&self, id: i64) -> Result<IngestReport> {
        let skills = self.list_skills()?;
        let s = skills
            .iter()
            .find(|x| x.id == id)
            .ok_or_else(|| Error::Msg(format!("skill {id} not found")))?;
        let mut problems = Vec::new();
        let mut warnings = Vec::new();
        if s.triggers.is_empty() {
            problems.push("missing triggers".into());
        }
        if s.tags.is_empty() {
            problems.push("missing tags".into());
        }
        if s.acceptance.trim().is_empty() {
            problems.push("missing acceptance criteria".into());
        }
        if s.body.trim().len() < 40 {
            problems.push("body too short to be a usable manual".into());
        }
        let lower = s.body.to_lowercase();
        for pat in INJECTION_PATTERNS {
            if lower.contains(pat) {
                problems.push(format!("suspicious pattern in body: {pat}"));
            }
        }
        // Trigger conflicts with already-routable manuals.
        for other in &skills {
            if other.id == id || !other.status.routable() {
                continue;
            }
            for t in &s.triggers {
                if other.triggers.contains(t) {
                    warnings.push(format!(
                        "trigger '{t}' also claimed by '{}'; bound/priority order decides",
                        other.name
                    ));
                }
            }
        }
        if problems.is_empty() && s.status == Status::Draft {
            self.set_skill_status(id, Status::Checked)?;
        }
        Ok(IngestReport {
            skill_id: id,
            status: if problems.is_empty() {
                Status::Checked
            } else {
                Status::Draft
            },
            problems,
            warnings,
        })
    }

    /// Human approval: pending_review -> trial. Trial manuals route at
    /// a score penalty until they prove themselves.
    pub fn approve_skill(&self, id: i64) -> Result<()> {
        let s = self
            .list_skills()?
            .into_iter()
            .find(|x| x.id == id)
            .ok_or_else(|| Error::Msg(format!("skill {id} not found")))?;
        if s.status != Status::PendingReview && s.status != Status::Checked {
            return msg(format!(
                "skill {id} is {}, only checked/pending_review can be approved",
                s.status.as_str()
            ));
        }
        self.set_skill_status(id, Status::Trial)
    }

    pub fn promote_skill(&self, id: i64) -> Result<()> {
        self.set_skill_status(id, Status::Active)
    }
}

// ------------------------------------------------------------- MCP probe

pub fn classify_tool_risk(name: &str, description: &str) -> &'static str {
    // Token-based matching: "skill" must not trigger "kill".
    let t = format!("{} {}", name.to_lowercase(), description.to_lowercase());
    let tokens: Vec<&str> = t
        .split(|c: char| !c.is_alphanumeric())
        .filter(|x| !x.is_empty())
        .collect();
    let has = |keys: &[&str]| {
        keys.iter().any(|k| {
            if k.is_ascii() {
                tokens.contains(k)
            } else {
                t.contains(k)
            }
        })
    };
    const DESTRUCTIVE: &[&str] = &[
        "delete", "remove", "drop", "destroy", "kill", "format", "wipe", "删除", "销毁",
    ];
    const WRITE: &[&str] = &[
        "write", "create", "update", "send", "post", "execute", "run", "patch", "upload", "submit",
        "report", "propose", "写入", "发送", "执行", "创建", "修改",
    ];
    if has(DESTRUCTIVE) {
        "destructive"
    } else if has(WRITE) {
        "write"
    } else {
        "read"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub server_name: String,
    pub server_version: String,
    pub tools: Vec<(String, String, String)>, // name, description, risk
    pub snapshot_hash: String,
    pub latency_ms: u64,
}

fn read_line_timeout(child: &mut Child, timeout: Duration) -> Result<String> {
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| Error::Msg("no stdout".into()))?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let _ = reader.read_line(&mut line);
        let _ = tx.send((line, reader));
    });
    match rx.recv_timeout(timeout) {
        Ok((line, reader)) => {
            // Put the reader back is not possible; caller keeps one probe
            // short-lived, so we return the line and drop the reader.
            drop(reader);
            Ok(line)
        }
        Err(_) => msg("probe timed out waiting for MCP response"),
    }
}

/// Probe a stdio MCP server: spawn it, send `initialize`, then
/// `tools/list`, classify tool risk, hash the tool snapshot.
/// This is a real protocol probe against a real process.
pub fn probe_stdio_mcp(command_line: &str, timeout: Duration) -> Result<ProbeResult> {
    let parts: Vec<&str> = command_line.split_whitespace().collect();
    if parts.is_empty() {
        return msg("empty command");
    }
    let started = Instant::now();
    let mut child = Command::new(parts[0])
        .args(&parts[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| Error::Msg("no stdin".into()))?;
    let init = serde_json::json!({
        "jsonrpc":"2.0","id":1,"method":"initialize",
        "params":{"protocolVersion":"2024-11-05","capabilities":{},
                  "clientInfo":{"name":"glovebox-probe","version":"0.1.0"}}
    });
    writeln!(stdin, "{init}")?;
    stdin.flush()?;
    let line = read_line_timeout(&mut child, timeout);
    let line = match line {
        Ok(l) => l,
        Err(e) => {
            let _ = child.kill();
            return Err(e);
        }
    };
    let init_resp: serde_json::Value = serde_json::from_str(&line)
        .map_err(|e| Error::Msg(format!("bad initialize response: {e}")))?;
    let server_name = init_resp["result"]["serverInfo"]["name"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let server_version = init_resp["result"]["serverInfo"]["version"]
        .as_str()
        .unwrap_or("")
        .to_string();
    // NOTE: stdout reader was consumed by the timeout helper, so a second
    // request cannot be read from the same child. Restart the process for
    // tools/list to keep the probe simple and robust.
    let _ = child.kill();
    let _ = child.wait();

    let mut child2 = Command::new(parts[0])
        .args(&parts[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdin2 = child2
        .stdin
        .take()
        .ok_or_else(|| Error::Msg("no stdin".into()))?;
    writeln!(stdin2, "{init}")?;
    writeln!(
        stdin2,
        "{}",
        serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"})
    )?;
    writeln!(
        stdin2,
        "{}",
        serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})
    )?;
    stdin2.flush()?;
    // Read lines until the id=2 response arrives.
    let stdout2 = child2
        .stdout
        .take()
        .ok_or_else(|| Error::Msg("no stdout".into()))?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let reader = BufReader::new(stdout2);
        for l in reader.lines() {
            match l {
                Ok(line) => {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    let mut tools = Vec::new();
    let deadline = Instant::now() + timeout;
    loop {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            let _ = child2.kill();
            return msg("probe timed out waiting for tools/list");
        }
        match rx.recv_timeout(remain) {
            Ok(line) => {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) {
                    if v["id"] == 2 {
                        if let Some(arr) = v["result"]["tools"].as_array() {
                            for t in arr {
                                let name = t["name"].as_str().unwrap_or("").to_string();
                                let desc = t["description"].as_str().unwrap_or("").to_string();
                                let risk = classify_tool_risk(&name, &desc).to_string();
                                tools.push((name, desc, risk));
                            }
                        }
                        break;
                    }
                }
            }
            Err(_) => {
                let _ = child2.kill();
                return msg("probe timed out waiting for tools/list");
            }
        }
    }
    let _ = child2.kill();
    let _ = child2.wait();
    let snapshot = tools
        .iter()
        .map(|(n, d, r)| format!("{n}|{d}|{r}"))
        .collect::<Vec<_>>()
        .join("\n");
    Ok(ProbeResult {
        server_name,
        server_version,
        snapshot_hash: content_hash(&snapshot),
        tools,
        latency_ms: started.elapsed().as_millis() as u64,
    })
}

impl Store {
    /// Probe an MCP server and record its tools + snapshot hash.
    /// A changed snapshot hash on re-probe means the server changed
    /// under us: status drops back to trial for re-review.
    pub fn probe_and_record(&self, mcp_id: i64, timeout: Duration) -> Result<ProbeResult> {
        let mcp = self
            .list_mcps()?
            .into_iter()
            .find(|m| m.id == mcp_id)
            .ok_or_else(|| Error::Msg(format!("mcp {mcp_id} not found")))?;
        if mcp.transport != "stdio" {
            return msg("only stdio probe is implemented in v0.1");
        }
        let probe = probe_stdio_mcp(&mcp.command, timeout)?;
        for (name, desc, _risk) in &probe.tools {
            self.upsert_tool(mcp_id, name, desc)?;
        }
        let changed = !mcp.snapshot_hash.is_empty() && mcp.snapshot_hash != probe.snapshot_hash;
        self.conn.execute(
            "UPDATE mcp_servers SET snapshot_hash=?1, version=?2 WHERE id=?3",
            params![probe.snapshot_hash, probe.server_version, mcp_id],
        )?;
        if changed && mcp.status == Status::Active {
            self.set_mcp_status(mcp_id, Status::Trial)?;
            self.audit(
                &mcp.name,
                "snapshot_changed",
                "dropped to trial for re-review",
            );
        }
        self.audit(
            &mcp.name,
            "probed",
            &format!("{} tools, {}ms", probe.tools.len(), probe.latency_ms),
        );
        Ok(probe)
    }
}

// ---------------------------------------------------------------- routing

/// Adjacent-tag graph for exploration fallback. When same-domain
/// manuals fail, routing walks to neighbouring domains to scout a
/// new path (e.g. reverse engineering -> penetration reconnaissance).
pub fn adjacent_tags(tag: &str) -> &'static [&'static str] {
    match tag {
        "逆向" | "reverse" => &[
            "渗透",
            "协议",
            "固件",
            "penetration",
            "protocol",
            "firmware",
        ],
        "渗透" | "penetration" => &["逆向", "协议", "reverse", "protocol"],
        "协议" | "protocol" => &["逆向", "渗透", "reverse", "penetration"],
        "固件" | "firmware" => &["逆向", "reverse"],
        "安卓" | "android" => &["逆向", "reverse"],
        _ => &[],
    }
}

impl Store {
    /// Route a task to ranked (MCP, skill) combinations.
    ///
    /// Tier order is fixed: 1 bound skills first, 2 same-tag match,
    /// 3 adjacent-tag exploration, 4 generic fallback. Inside a tier,
    /// combinations score on combo success rate, MCP success rate,
    /// priority tags, cost and queue. Reasons are returned so the
    /// workbench can show *why* this order, and the user can override.
    pub fn route(&self, task: &str) -> Result<RouteResult> {
        let mcps: Vec<McpServer> = self
            .list_mcps()?
            .into_iter()
            .filter(|m| m.status.routable())
            .collect();
        let skills: Vec<Skill> = self
            .list_skills()?
            .into_iter()
            .filter(|s| s.status.routable())
            .collect();
        let bindings = self.list_bindings()?;
        let binding_of = |mcp_id: i64, skill_id: i64| {
            bindings
                .iter()
                .find(|b| b.mcp_id == mcp_id && b.skill_id == skill_id)
        };

        let task_lower = task.to_lowercase();
        // Tags awakened by the task text (keyword triggers + tag names).
        let mut matched_tags: Vec<String> = Vec::new();
        for s in &skills {
            let hit = s
                .triggers
                .iter()
                .any(|t| !t.is_empty() && task_lower.contains(&t.to_lowercase()))
                || s.tags
                    .iter()
                    .any(|t| task_lower.contains(&t.to_lowercase()));
            if hit {
                for t in &s.tags {
                    if !matched_tags.contains(t) {
                        matched_tags.push(t.clone());
                    }
                }
            }
        }
        let adjacent: Vec<String> = matched_tags
            .iter()
            .flat_map(|t| adjacent_tags(t).iter().map(|s| s.to_string()))
            .filter(|t| !matched_tags.contains(t))
            .collect();

        let mut candidates: Vec<Candidate> = Vec::new();
        for mcp in &mcps {
            for skill in &skills {
                if skill
                    .anti_triggers
                    .iter()
                    .any(|t| !t.is_empty() && task_lower.contains(&t.to_lowercase()))
                {
                    continue;
                }
                let binding = binding_of(mcp.id, skill.id);
                let same_tag = skill.tags.iter().any(|t| matched_tags.contains(t));
                let adj_tag = skill.tags.iter().any(|t| adjacent.contains(t));
                let generic = skill.tags.iter().any(|t| t == "通用" || t == "generic");
                let (tier, mut reasons): (i64, Vec<String>) = if binding.is_some() && same_tag {
                    (1, vec!["已绑定优先".into()])
                } else if same_tag {
                    (2, vec!["同标签自动匹配".into()])
                } else if adj_tag {
                    (3, vec!["相邻标签探路".into()])
                } else if generic {
                    (4, vec!["通用方法论兜底".into()])
                } else {
                    continue;
                };
                let combo_rate = binding.map(|b| b.success_rate()).unwrap_or(0.5);
                let mut score = combo_rate * 40.0 + mcp.success_rate * 25.0;
                score += (5.0 - mcp.avg_cost.min(5.0)) * 3.0; // cheaper is better
                score += (5.0 - (mcp.queue_len as f64).min(5.0)) * 2.0; // shorter queue
                if binding.map(|b| b.priority).unwrap_or(false) {
                    score += 15.0;
                    reasons.push("绑定优先标记 +15".into());
                }
                if skill.priority_tag {
                    score += 10.0;
                    reasons.push("Skill 优先标签 +10".into());
                }
                if mcp.priority_tag {
                    score += 8.0;
                    reasons.push("MCP 优先标签 +8".into());
                }
                if skill.status == Status::Trial || mcp.status == Status::Trial {
                    score -= 5.0;
                    reasons.push("试用期 -5".into());
                }
                reasons.push(format!("组合成功率 {:.0}%", combo_rate * 100.0));
                reasons.push(format!("MCP 成功率 {:.0}%", mcp.success_rate * 100.0));
                candidates.push(Candidate {
                    mcp_id: mcp.id,
                    mcp_name: mcp.name.clone(),
                    skill_id: skill.id,
                    skill_name: skill.name.clone(),
                    tier,
                    score,
                    combo_success_rate: combo_rate,
                    reasons,
                });
            }
        }
        candidates.sort_by(|a, b| {
            a.tier.cmp(&b.tier).then(
                b.score
                    .partial_cmp(&a.score)
                    .unwrap_or(std::cmp::Ordering::Equal),
            )
        });
        Ok(RouteResult {
            task: task.to_string(),
            matched_tags,
            candidates,
        })
    }

    /// Seed the reverse-engineering sample set: 4 MCP registrations and
    /// 5 manuals, with the same manual bound as priority inside two
    /// different MCP servers (diversity). Sample data, clearly labelled.
    pub fn seed_sample(&self) -> Result<()> {
        if !self.list_mcps()?.is_empty() {
            return Ok(());
        }
        let rea = self.add_mcp(
            "REA MCP",
            "stdio",
            "rea-mcp --stdio",
            &["逆向".into()],
            Status::Active,
        )?;
        let ghidra = self.add_mcp(
            "Ghidra MCP",
            "stdio",
            "ghidra-mcp --stdio",
            &["逆向".into()],
            Status::Active,
        )?;
        let frida = self.add_mcp(
            "Frida MCP",
            "stdio",
            "frida-mcp --stdio",
            &["逆向".into(), "安卓".into()],
            Status::Trial,
        )?;
        let jadx = self.add_mcp(
            "Jadx MCP",
            "stdio",
            "jadx-mcp --stdio",
            &["安卓".into(), "逆向".into()],
            Status::Trial,
        )?;
        for (mid, tools) in [
            (
                rea,
                vec![
                    ("decompile", "decompile function"),
                    ("xrefs", "list cross references"),
                    ("rename_symbol", "rename a symbol"),
                ],
            ),
            (
                ghidra,
                vec![
                    ("analyze_binary", "analyze binary"),
                    ("list_functions", "list functions"),
                ],
            ),
            (
                frida,
                vec![
                    ("attach_process", "attach to process"),
                    ("hook_function", "hook a function at runtime"),
                ],
            ),
            (jadx, vec![("decompile_apk", "decompile apk to java")]),
        ] {
            for (n, d) in tools {
                self.upsert_tool(mid, n, d)?;
            }
        }
        let manuals = [
            (
                "授权校验逆向",
                "逆向,授权校验,license",
                "逆向",
                "定位校验函数并给出可复现的证据链：入口、判断分支、关键常量。",
            ),
            (
                "加壳入口分析",
                "逆向,加壳,脱壳,packed",
                "逆向",
                "识别壳类型，给出脱壳或动态绕过路径与验证方法。",
            ),
            (
                "渗透探路：授权面侦察",
                "渗透,授权面,探路",
                "渗透",
                "从外部攻击面侦察授权入口：本地 IPC、网络请求、配置与缓存。",
            ),
            (
                "安卓动态调试",
                "安卓,动态调试,frida,hook",
                "安卓",
                "用 Frida hook 关键函数，记录参数与返回值证据。",
            ),
            (
                "通用问题拆解",
                "通用,拆解",
                "通用",
                "把任务拆成可验证的小步，每步留证据，失败即换路。",
            ),
        ];
        let mut ids = Vec::new();
        for (name, triggers, tag, acceptance) in manuals {
            let skill = Skill {
                id: 0,
                name: name.into(),
                version: "1".into(),
                status: Status::Active,
                triggers: split_csv(triggers),
                anti_triggers: vec![],
                tags: vec![tag.into()],
                priority_tag: false,
                requires: vec![],
                acceptance: acceptance.into(),
                fallback: "失败则换同标签手册，再失败走相邻标签探路。".into(),
                body: format!("# {name}\n\n## 思路\n先确认目标与边界，再按检查点推进，每一步记录证据。\n\n## 检查点\n1. 入口定位\n2. 关键判断分支\n3. 结论复现\n\n## 失败预案\n同标签换手册，相邻标签探路，全部失败汇总上报。\n"),
                content_hash: String::new(),
                source: "builtin".into(),
            };
            ids.push(self.add_skill(&skill)?);
        }
        // Same manual, priority inside two different MCP servers.
        self.bind(rea, ids[0], true)?;
        self.bind(ghidra, ids[0], true)?;
        self.bind(rea, ids[1], false)?;
        self.bind(frida, ids[3], true)?;
        self.bind(jadx, ids[3], false)?;
        // Seed combo history so ranking has something real to chew on.
        for _ in 0..8 {
            self.record_outcome("sample: 逆向授权校验", rea, ids[0], 1, true, "sample seed")?;
        }
        for _ in 0..2 {
            self.record_outcome("sample: 逆向授权校验", rea, ids[0], 1, false, "sample seed")?;
        }
        for _ in 0..5 {
            self.record_outcome(
                "sample: 逆向授权校验",
                ghidra,
                ids[0],
                1,
                true,
                "sample seed",
            )?;
        }
        self.audit("seed", "sample_seeded", "reverse-engineering sample set");
        Ok(())
    }
}
