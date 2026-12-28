//! Glovebox desktop shell: a thin Tauri 2 window over glovebox-core.
//! Compatibility first (system WebView, no bundled Chromium),
//! lightweight (single-digit MB), kernel fully decoupled so the same
//! core runs in the CLI and the workbench MCP server.

use glovebox_core::{Status, Store};
use std::sync::Mutex;
use tauri::State;

struct AppState {
    store: Mutex<Store>,
}

#[tauri::command]
fn list_library(state: State<AppState>) -> Result<serde_json::Value, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    // McpServer itself carries no tool list; embed each server's probed
    // tools so the workbench detail pane can show them without a
    // per-server round trip.
    let mut mcps = Vec::new();
    for m in store.list_mcps().map_err(|e| e.to_string())? {
        let tools = store.list_tools(m.id).map_err(|e| e.to_string())?;
        let mut v = serde_json::to_value(&m).map_err(|e| e.to_string())?;
        v["tools"] = serde_json::to_value(tools).map_err(|e| e.to_string())?;
        mcps.push(v);
    }
    // Strip manual bodies: the workbench list never renders them and
    // 101 manuals would make the IPC payload needlessly large. Bodies
    // are fetched on demand through budgeted section loading.
    let mut skills = Vec::new();
    for s in store.list_skills().map_err(|e| e.to_string())? {
        let mut v = serde_json::to_value(&s).map_err(|e| e.to_string())?;
        if let Some(obj) = v.as_object_mut() { obj.remove("body"); }
        skills.push(v);
    }
    Ok(serde_json::json!({
        "mcps": mcps,
        "skills": skills,
        "bindings": store.list_bindings().map_err(|e| e.to_string())?,
        "proposals": store.list_proposals(true).map_err(|e| e.to_string())?,
    }))
}

#[tauri::command]
fn route_task(state: State<AppState>, task: String) -> Result<serde_json::Value, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    let result = store.route(&task).map_err(|e| e.to_string())?;
    serde_json::to_value(result).map_err(|e| e.to_string())
}

#[tauri::command]
fn bind_skill(state: State<AppState>, mcp_id: i64, skill_id: i64, priority: bool) -> Result<(), String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    store.bind(mcp_id, skill_id, priority).map_err(|e| e.to_string())
}

#[tauri::command]
fn unbind_skill(state: State<AppState>, mcp_id: i64, skill_id: i64) -> Result<(), String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    store.unbind(mcp_id, skill_id).map_err(|e| e.to_string())
}

#[tauri::command]
fn approve_proposal(state: State<AppState>, id: i64) -> Result<String, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    store.approve_proposal(id).map_err(|e| e.to_string())
}

#[tauri::command]
fn reject_proposal(state: State<AppState>, id: i64) -> Result<(), String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    store.reject_proposal(id).map_err(|e| e.to_string())
}

#[tauri::command]
fn approve_skill(state: State<AppState>, id: i64) -> Result<(), String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    store.approve_skill(id).map_err(|e| e.to_string())
}

fn main() {
    let db = std::env::var("GLOVEBOX_DB").unwrap_or_else(|_| "glovebox.db".into());
    let store = Store::open(&db).expect("open glovebox registry");
    let _ = store.seed_sample();
    let _ = Status::Active; // keep status type linked for future commands
    tauri::Builder::default()
        .manage(AppState { store: Mutex::new(store) })
        .invoke_handler(tauri::generate_handler![
            list_library,
            route_task,
            bind_skill,
            unbind_skill,
            approve_proposal,
            reject_proposal,
            approve_skill
        ])
        .run(tauri::generate_context!())
        .expect("run glovebox desktop");
}
