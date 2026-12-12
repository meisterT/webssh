//! Axum HTTP & multiplexed WebSocket server.

use std::sync::Arc;

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::get;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};

use crate::audit::{AuditEvent, AuditLogger};
use crate::auth::{extract_user, validate_ws_origin};
use crate::config::ServerConfig;
use crate::inventory::InventoryManager;
use crate::protocol::{ClientMsg, ServerMsg};
use crate::session::SessionRegistry;
use crate::web_assets;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<ServerConfig>,
    pub inventory: Arc<InventoryManager>,
    pub sessions: Arc<SessionRegistry>,
    pub audit: AuditLogger,
}

#[derive(Debug, Default, Deserialize)]
pub struct TerminalQuery {
    pub hosts: Option<String>,
    pub readonly: Option<String>,
}

impl TerminalQuery {
    fn parsed_hosts(&self) -> Option<Vec<String>> {
        self.hosts.as_ref().map(|h| {
            h.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
    }

    fn is_read_only(&self) -> bool {
        self.readonly.as_deref().is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/", get(index_page))
        .route("/terminal/{fleet}", get(terminal_page))
        .route("/assets/style.css", get(asset_css))
        .route("/assets/app.js", get(asset_js))
        .route("/api/me", get(api_me))
        .route("/api/fleets", get(api_fleets))
        .route("/api/fleet/{name}/hosts", get(api_fleet_hosts))
        .route("/api/sessions", get(api_sessions))
        .route("/ws/{fleet}", get(ws_handler))
        .with_state(state)
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, "ok\n")
}

async fn index_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(code) = extract_user(&headers, &state.config) {
        state.audit.log(
            "anonymous",
            "-",
            None,
            AuditEvent::AuthRejected,
            Some("GET /"),
        );
        return (code, "Authentication required\n").into_response();
    }
    Html(web_assets::render_index(&state.config.base_path)).into_response()
}

async fn terminal_page(
    State(state): State<AppState>,
    Path(fleet): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(code) = extract_user(&headers, &state.config) {
        state.audit.log(
            "anonymous",
            &fleet,
            None,
            AuditEvent::AuthRejected,
            Some("GET /terminal"),
        );
        return (code, "Authentication required\n").into_response();
    }
    Html(web_assets::render_index(&state.config.base_path)).into_response()
}

async fn asset_css() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        web_assets::STYLE_CSS,
    )
}

async fn asset_js() -> impl IntoResponse {
    (
        [
            (
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        web_assets::APP_JS,
    )
}

#[derive(Serialize)]
struct MeResponse {
    remote_user: String,
    dev_no_auth: bool,
}

async fn api_me(State(state): State<AppState>, headers: HeaderMap) -> Response {
    match extract_user(&headers, &state.config) {
        Ok(user) => Json(MeResponse {
            remote_user: user.username,
            dev_no_auth: state.config.dev_no_auth,
        })
        .into_response(),
        Err(code) => {
            state.audit.log(
                "anonymous",
                "-",
                None,
                AuditEvent::AuthRejected,
                Some("GET /api/me"),
            );
            (code, "Authentication required\n").into_response()
        }
    }
}

async fn api_fleets(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(code) = extract_user(&headers, &state.config) {
        state.audit.log(
            "anonymous",
            "-",
            None,
            AuditEvent::AuthRejected,
            Some("GET /api/fleets"),
        );
        return (code, "Authentication required\n").into_response();
    }
    let fleets = state.inventory.list_fleets().await;
    Json(fleets).into_response()
}

async fn api_fleet_hosts(
    State(state): State<AppState>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(code) = extract_user(&headers, &state.config) {
        state.audit.log(
            "anonymous",
            &name,
            None,
            AuditEvent::AuthRejected,
            Some("GET /api/fleet/hosts"),
        );
        return (code, "Authentication required\n").into_response();
    }
    match state.inventory.get_fleet(&name).await {
        Some(rec) => Json(rec.summary().hosts).into_response(),
        None => (StatusCode::NOT_FOUND, format!("fleet '{name}' not found")).into_response(),
    }
}

async fn api_sessions(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(code) = extract_user(&headers, &state.config) {
        state.audit.log(
            "anonymous",
            "-",
            None,
            AuditEvent::AuthRejected,
            Some("GET /api/sessions"),
        );
        return (code, "Authentication required\n").into_response();
    }
    let rooms = state.sessions.list_rooms().await;
    Json(rooms).into_response()
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Path(fleet): Path<String>,
    Query(query): Query<TerminalQuery>,
    headers: HeaderMap,
) -> Response {
    let user = match extract_user(&headers, &state.config) {
        Ok(u) => u,
        Err(code) => {
            state.audit.log(
                "anonymous",
                &fleet,
                None,
                AuditEvent::AuthRejected,
                Some("WS upgrade"),
            );
            return (code, "Authentication required\n").into_response();
        }
    };

    if let Err(reason) = validate_ws_origin(&headers, &state.config) {
        state.audit.log(
            &user.username,
            &fleet,
            None,
            AuditEvent::OriginRejected,
            Some(&reason),
        );
        return (StatusCode::FORBIDDEN, format!("Forbidden: {reason}\n")).into_response();
    }

    let hosts_filter = query.parsed_hosts();
    let read_only = query.is_read_only();

    let room = match state
        .sessions
        .get_or_create_room(&user.username, &fleet, hosts_filter.as_deref())
        .await
    {
        Ok(r) => r,
        Err((code, msg)) => return (code, msg).into_response(),
    };

    let (rx, initial_frame_json) = match room.subscribe() {
        Ok(pair) => pair,
        Err(msg) => return (StatusCode::TOO_MANY_REQUESTS, msg).into_response(),
    };

    let remote_user = user.username;
    let audit = state.audit.clone();
    ws.max_message_size(2 * 1024 * 1024)
        .on_upgrade(move |socket| {
            handle_ws_connection(
                socket,
                room,
                rx,
                initial_frame_json,
                remote_user,
                read_only,
                audit,
            )
        })
}

async fn handle_ws_connection(
    socket: WebSocket,
    room: Arc<crate::session::FleetRoom>,
    mut frame_rx: tokio::sync::broadcast::Receiver<Arc<String>>,
    initial_frame_json: Arc<String>,
    remote_user: String,
    read_only: bool,
    audit: AuditLogger,
) {
    let mode_detail = if read_only {
        "read-only"
    } else {
        "interactive"
    };
    audit.log(
        &remote_user,
        &room.fleet_name,
        None,
        AuditEvent::SessionAttach,
        Some(mode_detail),
    );

    let (mut ws_tx, mut ws_rx) = socket.split();

    let hello = ServerMsg::Hello {
        fleet: room.fleet_name.clone(),
        room_id: room.room_id.clone(),
        remote_user: remote_user.clone(),
        read_only,
        is_local: room.is_local,
        clients: room.summary().clients,
    };
    if let Ok(hello_json) = serde_json::to_string(&hello)
        && ws_tx.send(Message::Text(hello_json.into())).await.is_err()
    {
        room.detach_client();
        audit.log(
            &remote_user,
            &room.fleet_name,
            None,
            AuditEvent::SessionDetach,
            Some("hello write failed"),
        );
        return;
    }

    if ws_tx
        .send(Message::Text((*initial_frame_json).clone().into()))
        .await
        .is_err()
    {
        room.detach_client();
        audit.log(
            &remote_user,
            &room.fleet_name,
            None,
            AuditEvent::SessionDetach,
            Some("initial frame write failed"),
        );
        return;
    }

    let (direct_tx, mut direct_rx) = tokio::sync::mpsc::unbounded_channel::<String>();

    let writer = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                Some(direct) = direct_rx.recv() => {
                    if ws_tx.send(Message::Text(direct.into())).await.is_err() {
                        break;
                    }
                }
                recv_res = frame_rx.recv() => {
                    match recv_res {
                        Ok(frame_json) => {
                            if ws_tx.send(Message::Text((*frame_json).clone().into())).await.is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            // Slow browser client skipped an intermediate frame; continue with latest.
                            continue;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    let rt = tokio::runtime::Handle::current();
    while let Some(Ok(msg)) = ws_rx.next().await {
        match msg {
            Message::Text(txt) => match serde_json::from_str::<ClientMsg>(&txt) {
                Ok(client_msg) => {
                    let replies = room.handle_client_msg(&remote_user, read_only, client_msg, &rt);
                    for r in replies {
                        if let Ok(s) = serde_json::to_string(&r) {
                            let _ = direct_tx.send(s);
                        }
                    }
                }
                Err(e) => {
                    let err = ServerMsg::Error {
                        message: format!("invalid message: {e}"),
                    };
                    if let Ok(s) = serde_json::to_string(&err) {
                        let _ = direct_tx.send(s);
                    }
                }
            },
            Message::Close(_) => break,
            _ => {}
        }
    }

    writer.abort();
    room.detach_client();
    audit.log(
        &remote_user,
        &room.fleet_name,
        None,
        AuditEvent::SessionDetach,
        Some(mode_detail),
    );
}
