// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Linux enforcement of [`cua_driver_core::security_prompt`]: refuses agent
//! input aimed at polkit authentication agents and desktop credential prompts
//! (unless the dispatch boundary stamped `PromptInput::Allow` in unrestricted
//! mode).

use async_trait::async_trait;
use cua_driver_core::{
    protocol::ToolResult,
    security_prompt::{self, PromptInput, PromptOwner},
    tool::{Tool, ToolDef},
};
use serde_json::Value;

use crate::x11::WindowInfo;

/// Resolve the full executable basename for `pid` from `/proc/<pid>/exe`,
/// falling back to `/proc/<pid>/comm`. Reading `/proc/<pid>/exe` avoids the
/// kernel's 15-byte `comm` truncation (`polkit-gnome-au`).
pub fn process_name_for_pid(pid: u32) -> Option<String> {
    if let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) {
        if let Some(name) = exe.file_name().and_then(|n| n.to_str()) {
            let trimmed = name.trim_end_matches(" (deleted)").trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Return the matching security-prompt owner label for `pid` / `app_name`.
pub fn prompt_owner_for(pid: Option<u32>, app_name: Option<&str>) -> Option<String> {
    let proc_name = pid.and_then(process_name_for_pid);
    if security_prompt::linux_prompt_owner(app_name, proc_name.as_deref()) == PromptOwner::Always {
        return proc_name
            .or_else(|| app_name.map(str::to_owned))
            .or_else(|| Some("polkit".to_owned()));
    }
    None
}

fn prompt_owner_for_window(win: &WindowInfo) -> Option<String> {
    prompt_owner_for(win.pid, Some(win.app_name.as_str()))
}

fn point_in_window(win: &WindowInfo, x: f64, y: f64) -> bool {
    win.is_on_screen
        && win.width > 0
        && win.height > 0
        && x >= f64::from(win.x)
        && y >= f64::from(win.y)
        && x < f64::from(win.x) + f64::from(win.width)
        && y < f64::from(win.y) + f64::from(win.height)
}

/// Whether any Linux polkit / credential prompt window is currently on screen.
pub fn security_prompt_on_screen() -> bool {
    crate::wayland::list_windows_dispatch(None)
        .into_iter()
        .any(|w| w.is_on_screen && prompt_owner_for_window(&w).is_some())
}

fn desktop_points(args: &Value) -> Vec<(f64, f64)> {
    let mut pts = Vec::new();
    if let (Some(x), Some(y)) = (
        args.get("x").and_then(Value::as_f64),
        args.get("y").and_then(Value::as_f64),
    ) {
        pts.push((x, y));
    }
    if let (Some(x), Some(y)) = (
        args.get("from_x").and_then(Value::as_f64),
        args.get("from_y").and_then(Value::as_f64),
    ) {
        pts.push((x, y));
    }
    if let (Some(x), Some(y)) = (
        args.get("to_x").and_then(Value::as_f64),
        args.get("to_y").and_then(Value::as_f64),
    ) {
        pts.push((x, y));
    }
    pts
}

/// Check an input tool call's arguments against Linux security prompts.
/// Returns `Some(refusal)` if the call targets a polkit/credential prompt.
pub fn check_input_args(args: &Value) -> Option<ToolResult> {
    if PromptInput::from_args(args) == PromptInput::Allow {
        return None;
    }

    if let Some(pid) = args
        .get("pid")
        .and_then(Value::as_u64)
        .and_then(|p| u32::try_from(p).ok())
    {
        if let Some(owner) = prompt_owner_for(Some(pid), None) {
            return Some(security_prompt::refusal(&owner));
        }
    }

    let wid = args.get("window_id").and_then(Value::as_u64);
    let is_desktop_scope = args.get("scope").and_then(Value::as_str) == Some("desktop")
        || (args.get("pid").is_none() && wid.is_none());
    let pts = desktop_points(args);

    if wid.is_some() || is_desktop_scope {
        let windows = crate::wayland::list_windows_dispatch(None);
        if let Some(target_wid) = wid {
            if let Some(win) = windows.iter().find(|w| w.xid == target_wid) {
                if let Some(owner) = prompt_owner_for_window(win) {
                    return Some(security_prompt::refusal(&owner));
                }
            }
        }
        if is_desktop_scope {
            if !pts.is_empty() {
                for (x, y) in pts {
                    if let Some(owner) = windows
                        .iter()
                        .filter(|w| point_in_window(w, x, y))
                        .find_map(prompt_owner_for_window)
                    {
                        return Some(security_prompt::refusal(&owner));
                    }
                }
            } else {
                // Desktop-scope keyboard input (no pid/window_id/x/y) lands on the
                // focused window; refuse if a polkit/credential prompt is on screen.
                if let Some(owner) = windows
                    .iter()
                    .filter(|w| w.is_on_screen)
                    .find_map(prompt_owner_for_window)
                {
                    return Some(security_prompt::refusal(&owner));
                }
            }
        }
    }

    None
}

/// Wrapper enforcing Linux polkit/credential prompt protection on any input tool.
pub struct SecurityPromptGuardTool<T: Tool> {
    inner: T,
}

impl<T: Tool> SecurityPromptGuardTool<T> {
    pub fn new(inner: T) -> Self {
        Self { inner }
    }
}

#[async_trait]
impl<T: Tool + Send + Sync> Tool for SecurityPromptGuardTool<T> {
    fn def(&self) -> &ToolDef {
        self.inner.def()
    }

    async fn invoke(&self, args: Value) -> ToolResult {
        let check_args = args.clone();
        let refusal = tokio::task::spawn_blocking(move || check_input_args(&check_args))
            .await
            .ok()
            .flatten();
        if let Some(refused) = refusal {
            return refused;
        }
        self.inner.invoke(args).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn unrestricted_allow_arg_bypasses_check() {
        let args = json!({
            "scope": "desktop",
            "x": 100,
            "y": 100,
            "_security_prompt_input_allowed": true,
        });
        assert!(check_input_args(&args).is_none());
    }

    #[test]
    fn prompt_owner_detects_polkit_and_allows_normal_apps() {
        assert_eq!(
            prompt_owner_for(None, Some("polkit-gnome-authentication-agent-1")).as_deref(),
            Some("polkit-gnome-authentication-agent-1")
        );
        assert_eq!(
            prompt_owner_for(None, Some("hyprpolkitagent")).as_deref(),
            Some("hyprpolkitagent")
        );
        assert!(prompt_owner_for(None, Some("kitty")).is_none());
    }
}
