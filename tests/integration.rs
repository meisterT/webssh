use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use fleet_transport::mock_server::EphemeralSshServer;
use fleet_transport::{AuthConfig, KnownHosts, SshTransport};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use webssh::audit::AuditLogger;
use webssh::config::ServerConfig;
use webssh::inventory::InventoryManager;
use webssh::server::{AppState, build_router};
use webssh::session::SessionRegistry;

async fn spawn_test_server(
    config: ServerConfig,
    sessions_override: Option<Arc<SessionRegistry>>,
) -> (
    SocketAddr,
    Arc<SessionRegistry>,
    tokio::task::JoinHandle<()>,
) {
    let cfg = Arc::new(config);
    let audit = AuditLogger::open(cfg.audit_log.as_deref()).unwrap();
    let inventory = Arc::new(InventoryManager::new(Arc::clone(&cfg)));
    inventory.refresh_now().await;

    let sessions = sessions_override.unwrap_or_else(|| {
        SessionRegistry::new(Arc::clone(&cfg), Arc::clone(&inventory), audit.clone())
    });

    let state = AppState {
        config: Arc::clone(&cfg),
        inventory,
        sessions: Arc::clone(&sessions),
        audit,
    };
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, sessions, handle)
}

async fn connect_ws(
    addr: SocketAddr,
    path_and_query: &str,
    user: Option<&str>,
    origin: Option<&str>,
) -> Result<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    tokio_tungstenite::tungstenite::Error,
> {
    let url = format!("ws://{addr}{path_and_query}");
    let mut req = url.into_client_request().unwrap();
    if let Some(u) = user {
        req.headers_mut()
            .insert("X-Remote-User", u.parse().unwrap());
    }
    if let Some(o) = origin {
        req.headers_mut().insert("Origin", o.parse().unwrap());
    }
    let (ws, _) = tokio_tungstenite::connect_async(req).await?;
    Ok(ws)
}

async fn recv_json_matching<F>(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    timeout: Duration,
    mut pred: F,
) -> Value
where
    F: FnMut(&Value) -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !rem.is_zero(),
            "timed out waiting for expected WebSocket message"
        );
        let next = tokio::time::timeout(rem, ws.next())
            .await
            .expect("timed out reading WebSocket frame")
            .expect("WebSocket stream closed unexpectedly")
            .expect("WebSocket read error");
        if let WsMsg::Text(txt) = next
            && let Ok(val) = serde_json::from_str::<Value>(&txt)
            && pred(&val)
        {
            return val;
        }
    }
}

fn pane_text(pane: &Value) -> String {
    let mut out = String::new();
    if let Some(rows) = pane["rows_runs"].as_array() {
        for row in rows {
            if let Some(runs) = row.as_array() {
                for run in runs {
                    if let Some(s) = run[0].as_str() {
                        out.push_str(s);
                    }
                }
            }
            out.push('\n');
        }
    }
    out
}

#[tokio::test]
async fn enforces_auth_header_origin_check_and_clean_audit_log() {
    let dir = tempfile::tempdir().unwrap();
    let audit_path = dir.path().join("audit.jsonl");

    let mut cfg = ServerConfig::for_testing();
    cfg.local = Some(2);
    cfg.dev_no_auth = false;
    cfg.audit_log = Some(audit_path.clone());

    let (addr, sessions, srv) = spawn_test_server(cfg, None).await;
    let http = reqwest::Client::new();

    // 1. Unauthenticated requests rejected with 401
    let r = http
        .get(format!("http://{addr}/api/fleets"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 2. Authenticated request succeeds
    let r = http
        .get(format!("http://{addr}/api/me"))
        .header("X-Remote-User", "alice")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::OK);
    let me: Value = r.json().await.unwrap();
    assert_eq!(me["remote_user"], "alice");

    // 3. Cross-site Origin on WebSocket rejected with 403
    let err = connect_ws(
        addr,
        "/ws/local",
        Some("alice"),
        Some("https://evil.example.net"),
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("403"),
        "expected 403 for cross-site Origin, got: {err}"
    );

    // 4. Same-host Origin succeeds
    let origin = format!("http://{addr}");
    let mut ws = connect_ws(addr, "/ws/local", Some("alice"), Some(&origin))
        .await
        .unwrap();
    let hello = recv_json_matching(&mut ws, Duration::from_secs(5), |v| v["type"] == "hello").await;
    assert_eq!(hello["remote_user"], "alice");
    assert_eq!(hello["fleet"], "local");

    // Type a secret phrase and verify it NEVER appears in audit.jsonl
    ws.send(WsMsg::Text(
        json!({ "type": "input", "data": "SUPER_SECRET_KEYSTROKE_999\r" })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    let _ = ws.close(None).await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    let audit_contents = fs::read_to_string(&audit_path).unwrap();
    assert!(audit_contents.contains("auth_rejected"));
    assert!(audit_contents.contains("origin_rejected"));
    assert!(audit_contents.contains("session_create"));
    assert!(audit_contents.contains("session_attach"));
    assert!(
        !audit_contents.contains("SUPER_SECRET_KEYSTROKE_999"),
        "audit log must NEVER record keystrokes!"
    );

    sessions.close_all().await;
    srv.abort();
}

#[tokio::test]
async fn local_wall_supports_views_broadcast_safe_subset_close_search_and_persistence() {
    let mut cfg = ServerConfig::for_testing();
    cfg.local = Some(4);
    cfg.dev_no_auth = true;

    let (addr, sessions, srv) = spawn_test_server(cfg, None).await;
    let origin = format!("http://{addr}");

    // Connect Admin 1
    let mut ws1 = connect_ws(addr, "/ws/local", None, Some(&origin))
        .await
        .unwrap();
    let _ = recv_json_matching(&mut ws1, Duration::from_secs(5), |v| v["type"] == "hello").await;

    // Wait until all 4 local PTYs are connected
    let frame = recv_json_matching(&mut ws1, Duration::from_secs(8), |v| {
        v["type"] == "frame"
            && v["sessions"]
                .as_array()
                .is_some_and(|arr| arr.len() == 4 && arr.iter().all(|s| s["state"] != "connecting"))
    })
    .await;
    assert_eq!(frame["view_mode"], "grid");
    assert_eq!(frame["panes"].as_array().unwrap().len(), 4);

    // Broadcast a command to all 4 local shells
    ws1.send(WsMsg::Text(
        json!({ "type": "input", "data": "echo WEBSSH_MARKER_OK\r" })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();

    let echoed = recv_json_matching(&mut ws1, Duration::from_secs(8), |v| {
        v["type"] == "frame"
            && v["panes"].as_array().is_some_and(|panes| {
                panes.len() == 4
                    && panes
                        .iter()
                        .all(|p| pane_text(p).contains("WEBSSH_MARKER_OK"))
            })
    })
    .await;
    assert_eq!(echoed["panes"].as_array().unwrap().len(), 4);

    // Switch to Focus view -> only 1 visible pane streamed while all 4 remain in sessions metadata
    ws1.send(WsMsg::Text(
        json!({ "type": "set_view_mode", "mode": "focus" })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let focus_frame = recv_json_matching(&mut ws1, Duration::from_secs(5), |v| {
        v["type"] == "frame" && v["view_mode"] == "focus"
    })
    .await;
    assert_eq!(focus_frame["panes"].as_array().unwrap().len(), 1);
    assert_eq!(focus_frame["sessions"].as_array().unwrap().len(), 4);

    // Switch to Merge view -> wait for 300ms quiet debounce and verify identical panes merge!
    ws1.send(WsMsg::Text(
        json!({ "type": "set_view_mode", "mode": "merge" })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let merge_frame = recv_json_matching(&mut ws1, Duration::from_secs(6), |v| {
        v["type"] == "frame"
            && v["view_mode"] == "merge"
            && v["panes"].as_array().is_some_and(|panes| {
                !panes.is_empty()
                    && panes.len() <= 4
                    && panes
                        .iter()
                        .any(|p| p["group_members"].as_array().is_some_and(|g| g.len() >= 2))
            })
    })
    .await;
    assert!(merge_frame["panes"].as_array().unwrap().len() <= 4);

    // Scrollback search across all 4 panes
    ws1.send(WsMsg::Text(
        json!({ "type": "search_query", "query": "WEBSSH_MARKER_OK" })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let search = recv_json_matching(&mut ws1, Duration::from_secs(5), |v| {
        v["type"] == "search_results"
    })
    .await;
    assert_eq!(search["matches"].as_array().unwrap().len(), 4);

    // Command palette @prod and glob targeting
    ws1.send(WsMsg::Text(
        json!({ "type": "launcher_query", "query": "@prod" })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let pal = recv_json_matching(&mut ws1, Duration::from_secs(5), |v| {
        v["type"] == "launcher_results"
    })
    .await;
    let first_item = &pal["items"][0];
    assert_eq!(first_item["kind"], "target");
    assert_eq!(first_item["session_ids"].as_array().unwrap().len(), 2);

    // Multi-admin read-only observer attach
    let mut ro_ws = connect_ws(addr, "/ws/local?readonly=1", None, Some(&origin))
        .await
        .unwrap();
    let ro_hello =
        recv_json_matching(&mut ro_ws, Duration::from_secs(5), |v| v["type"] == "hello").await;
    assert_eq!(ro_hello["read_only"], true);

    // Observer attempting to send input gets a warning toast and cannot mutate view mode
    ro_ws
        .send(WsMsg::Text(
            json!({ "type": "set_view_mode", "mode": "grid" })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let toast =
        recv_json_matching(&mut ro_ws, Duration::from_secs(5), |v| v["type"] == "toast").await;
    assert_eq!(toast["level"], "warn");

    // Disconnect Admin 1 & Observer, then reattach Admin 2 -> session persists!
    let _ = ws1.close(None).await;
    let _ = ro_ws.close(None).await;
    tokio::time::sleep(Duration::from_millis(120)).await;

    let mut ws2 = connect_ws(addr, "/ws/local", None, Some(&origin))
        .await
        .unwrap();
    let _ = recv_json_matching(&mut ws2, Duration::from_secs(5), |v| v["type"] == "hello").await;
    let reattached =
        recv_json_matching(&mut ws2, Duration::from_secs(5), |v| v["type"] == "frame").await;
    assert_eq!(reattached["sessions"].as_array().unwrap().len(), 4);
    assert!(pane_text(&reattached["panes"][0]).contains("WEBSSH_MARKER_OK"));

    // Critical safety invariant: closing the last host in a Subset must leave Subset EMPTY
    // (never silently fall back to Single / typing into a neighbor!).
    ws2.send(WsMsg::Text(
        json!({ "type": "set_scope", "scope": { "kind": "subset", "ids": [0] } })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let _ = recv_json_matching(&mut ws2, Duration::from_secs(5), |v| {
        v["type"] == "frame" && v["scope"]["kind"] == "subset" && v["scope"]["ids"] == json!([0])
    })
    .await;

    ws2.send(WsMsg::Text(
        json!({ "type": "close_pane", "session_id": 0 })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let after_close = recv_json_matching(&mut ws2, Duration::from_secs(5), |v| {
        v["type"] == "frame" && v["sessions"].as_array().unwrap().len() == 3
    })
    .await;
    assert_eq!(after_close["scope"]["kind"], "subset");
    assert_eq!(after_close["scope"]["ids"], json!([]));

    // Typing now must not reach any remaining session!
    ws2.send(WsMsg::Text(
        json!({ "type": "input", "data": "echo SHOULD_NOT_RUN\r" })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    ws2.send(WsMsg::Text(
        json!({ "type": "search_query", "query": "SHOULD_NOT_RUN" })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let empty_search = recv_json_matching(&mut ws2, Duration::from_secs(5), |v| {
        v["type"] == "search_results" && v["query"] == "SHOULD_NOT_RUN"
    })
    .await;
    assert!(empty_search["matches"].as_array().unwrap().is_empty());

    // Mass clear-screen ignores the (empty) broadcast scope and reaches every connected host.
    // Park `cat` in each shell so the tty echoes the Ctrl+L as a visible `^L`, independent of
    // which shell the test machine runs.
    for msg in [
        json!({ "type": "set_view_mode", "mode": "grid" }),
        json!({ "type": "set_scope", "scope": { "kind": "all" } }),
        json!({ "type": "input", "data": "cat\r" }),
    ] {
        ws2.send(WsMsg::Text(msg.to_string().into())).await.unwrap();
    }
    // Let the hosts go quiet: a host with no output for 350ms reports `Idle`, not `Streaming`.
    tokio::time::sleep(Duration::from_millis(800)).await;
    for msg in [
        json!({ "type": "set_scope", "scope": { "kind": "subset", "ids": [] } }),
        json!({ "type": "clear_screen" }),
    ] {
        ws2.send(WsMsg::Text(msg.to_string().into())).await.unwrap();
    }
    let cleared = recv_json_matching(&mut ws2, Duration::from_secs(8), |v| {
        v["type"] == "frame"
            && v["scope"]["kind"] == "subset"
            && v["panes"].as_array().is_some_and(|panes| {
                panes.len() == 3 && panes.iter().all(|p| pane_text(p).contains("^L"))
            })
    })
    .await;
    assert_eq!(cleared["scope"]["ids"], json!([]));

    let _ = ws2.close(None).await;
    sessions.close_all().await;
    srv.abort();
}

#[tokio::test]
async fn ssh_wg_fleet_inventory_and_interactive_host_key_modal_flow() {
    let dir = tempfile::tempdir().unwrap();
    let fleets_json = dir.path().join("wg_fleets.json");
    let known_hosts_path = dir.path().join("known_hosts");

    // Spawn two ephemeral in-process russh servers
    let ssh1 = EphemeralSshServer::spawn("wg-node-1").await.unwrap();
    let ssh2 = EphemeralSshServer::spawn("wg-node-2").await.unwrap();

    fs::write(
        &fleets_json,
        json!({
            "demo-wg": {
                "ssh_user": "ops",
                "hosts": [
                    { "alias": "wg-node-1", "ip": "127.0.0.1", "port": ssh1.addr.port(), "tags": ["wg"] },
                    { "alias": "wg-node-2", "ip": "127.0.0.1", "port": ssh2.addr.port(), "tags": ["wg"] }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    let mut cfg = ServerConfig::for_testing();
    cfg.wg_fleets_json = fleets_json;
    cfg.known_hosts = Some(known_hosts_path.clone());
    cfg.dev_no_auth = true;

    let cfg_arc = Arc::new(cfg.clone());
    let audit = AuditLogger::open(None).unwrap();
    let inventory = Arc::new(InventoryManager::new(Arc::clone(&cfg_arc)));
    inventory.refresh_now().await;

    let kh_for_factory = known_hosts_path.clone();
    let registry = SessionRegistry::with_ssh_transport_override(
        Arc::clone(&cfg_arc),
        Arc::clone(&inventory),
        audit,
        move |prompt, _aliases| {
            let auth = AuthConfig {
                use_agent: false,
                passphrase: None,
                password: None,
                allow_none_auth: true,
            };
            Arc::new(SshTransport::new(
                KnownHosts::open(kh_for_factory.clone()),
                prompt,
                auth,
            ))
        },
    );

    let (addr, sessions, srv) = spawn_test_server(cfg, Some(registry)).await;
    let origin = format!("http://{addr}");

    let mut ws = connect_ws(addr, "/ws/demo-wg", None, Some(&origin))
        .await
        .unwrap();
    let _ = recv_json_matching(&mut ws, Duration::from_secs(5), |v| v["type"] == "hello").await;

    // Unsigned ephemeral hosts trigger interactive host-key challenges in the browser modal
    let mut approved_ids = std::collections::BTreeSet::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        let frame = recv_json_matching(
            &mut ws,
            deadline.saturating_duration_since(tokio::time::Instant::now()),
            |v| v["type"] == "frame",
        )
        .await;

        if let Some(pending) = frame["pending_host_keys"].as_array() {
            for ch in pending {
                let cid = ch["challenge_id"].as_u64().unwrap();
                if approved_ids.insert(cid) {
                    ws.send(WsMsg::Text(
                        json!({
                            "type": "host_key_reply",
                            "challenge_id": cid,
                            "decision": "trust_and_save"
                        })
                        .to_string()
                        .into(),
                    ))
                    .await
                    .unwrap();
                }
            }
        }

        let all_connected = frame["sessions"]
            .as_array()
            .is_some_and(|arr| arr.len() == 2 && arr.iter().all(|s| s["state"] == "idle"));
        if all_connected {
            break;
        }
    }
    assert_eq!(approved_ids.len(), 2);

    // Broadcast `hostname` over SSH to both hosts and verify distinct outputs + inline diff!
    ws.send(WsMsg::Text(
        json!({ "type": "input", "data": "hostname\r" })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();

    let host_frame = recv_json_matching(&mut ws, Duration::from_secs(8), |v| {
        v["type"] == "frame"
            && v["panes"].as_array().is_some_and(|panes| {
                panes.len() == 2
                    && pane_text(&panes[0]).contains("wg-node-1")
                    && pane_text(&panes[1]).contains("wg-node-2")
            })
    })
    .await;
    assert_eq!(host_frame["panes"].as_array().unwrap().len(), 2);

    // Verify known_hosts persisted both host keys
    let kh_text = fs::read_to_string(&known_hosts_path).unwrap();
    assert!(kh_text.lines().count() >= 2);

    let _ = ws.close(None).await;
    sessions.close_all().await;
    srv.abort();
}
