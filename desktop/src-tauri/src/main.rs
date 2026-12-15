// KATORDINALS WALLET desktop shell (Tauri 2).
// Pre-audit, testnet/regtest only, NO REAL FUNDS.
// v0 scaffold: shared wallet UI in the webview behind the platform shim.
// Final design (KAT-MULTIPLATFORM-ARCHITECTURE): vault behind this Rust
// command boundary; no seed/key material crosses IPC except public data.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[tauri::command]
fn shell_info() -> serde_json::Value {
    serde_json::json!({
        "platform": "desktop",
        "network": "testnet/regtest",
        "preAudit": true,
        "realFunds": false,
        "balance": "UNKNOWN"
    })
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![shell_info])
        .run(tauri::generate_context!())
        .expect("error while running KATORDINALS WALLET");
}
