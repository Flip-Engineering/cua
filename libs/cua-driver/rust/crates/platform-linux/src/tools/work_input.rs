// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use async_trait::async_trait;
use cua_driver_core::{
    protocol::ToolResult,
    tool::{Tool, ToolDef},
};
use serde_json::{json, Value};
use std::sync::OnceLock;

/// Enabled only by the Linux Space VM image. The VM bridge calls it before
/// using a work session, and closes that same session through end_session.
pub(super) struct StartWorkInput;

#[async_trait]
impl Tool for StartWorkInput {
    fn def(&self) -> &ToolDef {
        static DEF: OnceLock<ToolDef> = OnceLock::new();
        DEF.get_or_init(|| ToolDef {
            name: "start_work_input".into(),
            description: "Attach the input devices for this work session.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "session": cua_driver_core::tool_schema::session_schema(),
                    "name": { "type": "string" }
                },
                "required": ["session"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            idempotent: true,
            open_world: false,
        })
    }

    async fn invoke(&self, args: Value) -> ToolResult {
        let name = args["name"]
            .as_str()
            .and_then(cursor_overlay::sanitize_session_label);
        let Some(session) = super::impl_::named_session_cursor_key(&args) else {
            return ToolResult::error("A named work session is required.");
        };
        let result = tokio::task::spawn_blocking({
            let session = session.clone();
            let name = name.clone();
            move || crate::input::start_work_input(&session, name)
        })
        .await;
        match result {
            Ok(Ok(())) => {
                crate::overlay::send_command_for(
                    session,
                    cursor_overlay::OverlayCommand::SetSessionLabel(name.unwrap_or_default()),
                );
                ToolResult::text("This work's pointer and keyboard are ready.")
            }
            Ok(Err(error)) if error.is::<crate::input::WorkInputCapacity>() => {
                ToolResult::error(error.to_string()).with_structured(json!({
                    "code": "work_input_capacity",
                    "error": error.to_string(),
                }))
            }
            _ => ToolResult::error("The VM could not attach the work's pointer and keyboard.")
                .with_structured(json!({ "code": "work_input_unavailable" })),
        }
    }
}
