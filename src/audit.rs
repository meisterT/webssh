//! Structured security audit logger.
//!
//! Logs `(remote_user, fleet, host, event)` lifecycle records via `tracing` and an optional
//! JSONL audit file. By design, this module NEVER logs keystrokes, terminal output, or passwords.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use serde::Serialize;

#[derive(Debug, Copy, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEvent {
    SessionCreate,
    SessionAttach,
    SessionDetach,
    SessionReap,
    HostConnect,
    HostDisconnect,
    HostReconnect,
    HostClose,
    HostKeyDecision,
    AuthRejected,
    OriginRejected,
}

#[derive(Serialize)]
struct AuditRecord<'a> {
    ts: String,
    remote_user: &'a str,
    fleet: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<&'a str>,
    event: AuditEvent,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'a str>,
}

#[derive(Clone, Default)]
pub struct AuditLogger {
    file: Option<Arc<Mutex<File>>>,
}

impl AuditLogger {
    pub fn open(path: Option<&Path>) -> std::io::Result<Self> {
        let file = match path {
            Some(p) => {
                if let Some(parent) = p.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                let f = OpenOptions::new().create(true).append(true).open(p)?;
                Some(Arc::new(Mutex::new(f)))
            }
            None => None,
        };
        Ok(Self { file })
    }

    pub fn log(
        &self,
        remote_user: &str,
        fleet: &str,
        host: Option<&str>,
        event: AuditEvent,
        detail: Option<&str>,
    ) {
        let ts = Utc::now().to_rfc3339();
        tracing::info!(
            target: "webssh::audit",
            %ts,
            remote_user,
            fleet,
            host = host.unwrap_or(""),
            event = ?event,
            detail = detail.unwrap_or(""),
            "audit"
        );

        if let Some(file_arc) = &self.file {
            let record = AuditRecord {
                ts,
                remote_user,
                fleet,
                host,
                event,
                detail,
            };
            if let Ok(line) = serde_json::to_string(&record)
                && let Ok(mut f) = file_arc.lock()
            {
                let _ = writeln!(f, "{line}");
            }
        }
    }
}
