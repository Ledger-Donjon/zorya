// SPDX-FileCopyrightText: 2025 Ledger https://www.ledger.com - INSTITUT MINES TELECOM
//
// SPDX-License-Identifier: Apache-2.0

pub mod analysis;
pub mod cpu_state;
pub mod evaluate_z3;
pub mod explore_ast;
pub mod func_index;
pub mod function_signatures;
mod futex_manager;
pub mod gating_stats;
pub mod go_version;
pub mod json_report;
pub mod memory_x86_64;
pub mod overlay_path_analysis;
pub mod overlay_state;
pub mod panic_reach;
pub mod race_report;
pub mod recursion_scan;
pub mod run_status;
pub mod runtime_info;
pub mod simplify_z3;
pub mod state_manager;
pub mod thread_loader;
pub mod thread_manager;
pub mod virtual_file_system;

pub use cpu_state::CpuState;
pub use evaluate_z3::evaluate_args_z3;
pub use function_signatures::FunctionSignature;
pub use memory_x86_64::MemoryX86_64;
pub use overlay_path_analysis::{
    analyze_untaken_path_with_overlay, OverlayPathAnalysisResult, DEFAULT_MAX_OVERLAY_DEPTH,
    PLUGIN_MAX_OVERLAY_DEPTH,
};
pub use overlay_state::{CpuStateOverlay, MemoryRegionOverlay, OverlayState};
pub use runtime_info::{RuntimeGOffsets, RuntimeInfo};
pub use state_manager::State;
pub use thread_loader::load_threads_from_dumps;
pub use thread_manager::{
    CheckpointType, ContextKind, OSThread, SchedulingPolicy, ThreadManager, ThreadStatus,
};
pub use virtual_file_system::VirtualFileSystem;

/// Compute the lowercase hex SHA-256 of `path` using `sha256sum`.
pub fn sha256_of_file(path: &str) -> Option<String> {
    let out = std::process::Command::new("sha256sum")
        .arg("--")
        .arg(path)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .map(str::to_string)
}

/// True when `force_env` is not set to `1`/`true`, every file in
/// `artifact_paths` exists and is non-empty, and `hash_file` matches
/// `binary_hash`.
pub fn cache_matches_binary(
    artifact_paths: &[&str],
    hash_file: &str,
    binary_hash: Option<&str>,
    force_env: &str,
) -> bool {
    let forced = std::env::var(force_env)
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if forced {
        return false;
    }
    let Some(expected) = binary_hash else {
        return false;
    };
    let all_present = artifact_paths
        .iter()
        .all(|p| std::fs::metadata(p).map(|m| m.len() > 0).unwrap_or(false));
    if !all_present {
        return false;
    }
    std::fs::read_to_string(hash_file)
        .map(|h| h.trim() == expected)
        .unwrap_or(false)
}

/// Persist `binary_hash` into `hash_file` after regenerating a cached artifact.
pub fn write_cache_hash(hash_file: &str, binary_hash: Option<&str>) {
    if let Some(hash) = binary_hash {
        let _ = std::fs::write(hash_file, format!("{}\n", hash));
    }
}

/// Resolve the trusted Zorya root directory from `ZORYA_DIR`, failing closed if
/// it is unset, empty, or does not exist as a directory.
pub fn resolve_zorya_dir() -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let raw = std::env::var("ZORYA_DIR").map_err(|_| {
        "ZORYA_DIR environment variable is not set; refusing to resolve helper scripts relative to the current directory"
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("ZORYA_DIR environment variable is empty".into());
    }
    let dir = std::fs::canonicalize(trimmed)
        .map_err(|e| format!("ZORYA_DIR '{}' cannot be resolved: {}", trimmed, e))?;
    if !dir.is_dir() {
        return Err(format!("ZORYA_DIR '{}' is not a directory", dir.display()).into());
    }
    Ok(dir)
}

/// Resolve a helper script inside `<ZORYA_DIR>/scripts/<script_name>`, failing
/// closed if `ZORYA_DIR` is unknown or the script does not exist there.
pub fn resolve_zorya_script(
    script_name: &str,
) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let zorya_dir = resolve_zorya_dir()?;
    let script_path = zorya_dir.join("scripts").join(script_name);
    if !script_path.is_file() {
        return Err(format!(
            "Trusted helper script not found at {}",
            script_path.display()
        )
        .into());
    }
    Ok(script_path)
}
