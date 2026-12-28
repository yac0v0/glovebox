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
    Ok(serde_json::json!({
        "mcps": store.list_mcps().map_err(|e| e.to_string())?,
        "skills": store.list_skills().map_err(|e| e.to_string())?,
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
