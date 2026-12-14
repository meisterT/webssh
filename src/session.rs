//! Persistent server-side `FleetRoom` and `SessionRegistry`.
//!
//! Keeps all SSH connections, `libghostty-vt` terminals, viewport diffing, and Merge grouping
//! on the server; streams only visible panes to connected browsers throttled to ~30–60 fps
//! when `output_version()` or room state changes.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use fleet_core::{
    BroadcastScope, ConnectionState, FleetManager, LauncherAction, PaneDiff, PaneLines, SessionId,
    ViewMode, compute_viewport_diff, group_identical_panes, query_launcher, row_to_string,
};
use fleet_inventory::HostEntry;
use fleet_transport::{
    AuthConfig, ChannelHostKeyPrompt, HostKeyChallenge, HostKeyDecision, KnownHosts,
    LocalPtyTransport, PtySize, SshTransport, Transport,
};
use fleet_vt::{RenderSnapshot, ScrollAction};
use serde::Serialize;
use tokio::sync::{Notify, RwLock as AsyncRwLock, broadcast, mpsc, oneshot};

use crate::audit::{AuditEvent, AuditLogger};
use crate::config::ServerConfig;
use crate::inventory::InventoryManager;
use crate::protocol::{
    ClientMsg, ServerMsg, WireFilterCounts, WireHostKeyChallenge, WireHostKeyDecision,
    WireLauncherItem, WirePaneSnapshot, WireScope, WireScopeAction, WireScrollAction,
    WireScrollbar, WireSearchMatch, WireSessionMeta, WireViewMode, encode_snapshot,
};
use crate::ssh_ca::CertAwareHostKeyPrompt;

const TOP_HUD_HEIGHT: f32 = 42.0;
const PANE_HEADER_HEIGHT: f32 = 28.0;
const PANE_GAP: f32 = 8.0;
const FILMSTRIP_WIDTH: f32 = 248.0;
const MERGE_QUIET_DEBOUNCE: Duration = Duration::from_millis(300);
const MERGE_MAX_DEBOUNCE: Duration = Duration::from_millis(2500);
const DIFF_MAX_PANES: usize = 64;
const LARGE_FLEET_MERGE_THRESHOLD: usize = 12;

#[derive(Debug, Copy, Clone)]
pub struct ViewportMetrics {
    pub width: f32,
    pub height: f32,
    pub cell_w: f32,
    pub cell_h: f32,
    /// Actual measured `#pane-wall` container dimensions when reported by the browser.
    /// Already excludes HUD, sidebar (in any view), search bar, and outer padding.
    pub wall_width: Option<f32>,
    pub wall_height: Option<f32>,
}

impl Default for ViewportMetrics {
    fn default() -> Self {
        Self {
            width: 1280.0,
            height: 760.0,
            cell_w: 8.4,
            cell_h: 17.0,
            wall_width: None,
            wall_height: None,
        }
    }
}

struct PendingHostKey {
    challenge_id: u64,
    host: String,
    port: u16,
    fingerprint: String,
    reply: Option<oneshot::Sender<HostKeyDecision>>,
}

struct RoomState {
    fleet: FleetManager,
    show_diff: bool,
    grid_page: usize,
    viewport: ViewportMetrics,
    state_version: u64,
    frame_seq: u64,
    connected_clients: usize,
    last_empty_at: Option<Instant>,
    // Merge view state (matching a440mux)
    merged_groups: HashMap<SessionId, Vec<SessionId>>,
    merged_group_order: Vec<SessionId>,
    merge_dirty: bool,
    merge_last_rebuilt: Instant,
    last_merge_sig: (u64, Option<SessionId>, bool),
    // Pending interactive host-key prompts for unsigned/unknown SSH hosts
    pending_host_keys: BTreeMap<u64, PendingHostKey>,
    next_challenge_id: u64,
    // Track last known connection states for audit logging
    last_conn_states: HashMap<SessionId, bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RoomSummary {
    pub room_id: String,
    pub fleet_name: String,
    pub is_local: bool,
    pub host_count: usize,
    pub connected_hosts: usize,
    pub clients: usize,
    pub idle_secs: u64,
}

pub struct FleetRoom {
    pub room_id: String,
    pub fleet_name: String,
    pub is_local: bool,
    state: Mutex<RoomState>,
    host_aliases: Arc<RwLock<HashMap<String, Vec<String>>>>,
    wake: Arc<Notify>,
    frame_tx: broadcast::Sender<Arc<String>>,
    audit: AuditLogger,
    inventory: Arc<InventoryManager>,
    config: Arc<ServerConfig>,
    last_pushed_sig: AtomicU64,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
}

impl FleetRoom {
    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        room_id: String,
        fleet_name: String,
        is_local: bool,
        hosts: Vec<HostEntry>,
        transport: Arc<dyn Transport>,
        host_key_rx: Option<mpsc::UnboundedReceiver<HostKeyChallenge>>,
        host_aliases: Arc<RwLock<HashMap<String, Vec<String>>>>,
        inventory: Arc<InventoryManager>,
        audit: AuditLogger,
        config: Arc<ServerConfig>,
        rt: &tokio::runtime::Handle,
    ) -> anyhow::Result<Arc<Self>> {
        // Populate host_aliases map for Host CA principal matching
        if let Ok(mut map) = host_aliases.write() {
            for h in &hosts {
                let entry = map.entry(h.hostname.clone()).or_default();
                if !entry.contains(&h.alias) {
                    entry.push(h.alias.clone());
                }
            }
        }

        let initial_size = PtySize {
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        };
        let mut fleet = FleetManager::new(transport, hosts, initial_size, config.max_scrollback)?;
        if fleet.sessions.len() > LARGE_FLEET_MERGE_THRESHOLD {
            fleet.view_mode = ViewMode::Merge;
            fleet.normalize_diff = true;
        }
        let wake = Arc::new(Notify::new());
        {
            let w = Arc::clone(&wake);
            fleet.set_wake_callback(Arc::new(move || {
                w.notify_one();
            }));
        }

        let last_conn_states: HashMap<SessionId, bool> =
            fleet.sessions.iter().map(|s| (s.id, false)).collect();

        fleet.spawn_connect_all(rt);

        let (frame_tx, _) = broadcast::channel::<Arc<String>>(16);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let room = Arc::new(Self {
            room_id,
            fleet_name,
            is_local,
            state: Mutex::new(RoomState {
                fleet,
                show_diff: true,
                grid_page: 0,
                viewport: ViewportMetrics::default(),
                state_version: 1,
                frame_seq: 0,
                connected_clients: 0,
                last_empty_at: Some(Instant::now()),
                merged_groups: HashMap::new(),
                merged_group_order: Vec::new(),
                merge_dirty: true,
                merge_last_rebuilt: Instant::now(),
                last_merge_sig: (0, None, false),
                pending_host_keys: BTreeMap::new(),
                next_challenge_id: 1,
                last_conn_states,
            }),
            host_aliases,
            wake,
            frame_tx,
            audit,
            inventory,
            config: Arc::clone(&config),
            last_pushed_sig: AtomicU64::new(0),
            shutdown_tx: Mutex::new(Some(shutdown_tx)),
        });

        // Bridge interactive SSH host-key challenges into room state
        if let Some(mut rx) = host_key_rx {
            let room_weak = Arc::downgrade(&room);
            rt.spawn(async move {
                while let Some(ch) = rx.recv().await {
                    let Some(r) = room_weak.upgrade() else {
                        let _ = ch.reply.send(HostKeyDecision::Reject);
                        break;
                    };
                    {
                        let mut st = r.state.lock().unwrap();
                        let cid = st.next_challenge_id;
                        st.next_challenge_id += 1;
                        st.pending_host_keys.insert(
                            cid,
                            PendingHostKey {
                                challenge_id: cid,
                                host: ch.host,
                                port: ch.port,
                                fingerprint: ch.fingerprint,
                                reply: Some(ch.reply),
                            },
                        );
                        st.state_version += 1;
                    }
                    r.wake.notify_one();
                }
            });
        }

        // Start throttled server-side frame pump (~30-60 fps, only when dirty)
        let pump_room = Arc::downgrade(&room);
        let frame_interval = Duration::from_millis(config.frame_interval_ms());
        rt.spawn(async move {
            let mut shutdown_rx = shutdown_rx;
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    _ = async {
                        let Some(r) = pump_room.upgrade() else {
                            return;
                        };
                        tokio::select! {
                            _ = r.wake.notified() => {}
                            _ = tokio::time::sleep(Duration::from_millis(350)) => {}
                        }
                    } => {}
                }

                let Some(r) = pump_room.upgrade() else {
                    break;
                };

                r.maybe_publish_frame();
                tokio::time::sleep(frame_interval).await;
            }
        });

        Ok(room)
    }

    pub fn summary(&self) -> RoomSummary {
        let st = self.state.lock().unwrap();
        let connected_hosts = st
            .fleet
            .sessions
            .iter()
            .filter(|s| s.connection_state().is_connected())
            .count();
        let idle_secs = st.last_empty_at.map(|t| t.elapsed().as_secs()).unwrap_or(0);
        RoomSummary {
            room_id: self.room_id.clone(),
            fleet_name: self.fleet_name.clone(),
            is_local: self.is_local,
            host_count: st.fleet.sessions.len(),
            connected_hosts,
            clients: st.connected_clients,
            idle_secs,
        }
    }

    pub fn subscribe(&self) -> Result<(broadcast::Receiver<Arc<String>>, Arc<String>), String> {
        let mut st = self.state.lock().unwrap();
        if st.connected_clients >= self.config.max_clients_per_session {
            return Err(format!(
                "maximum clients per session ({}) reached",
                self.config.max_clients_per_session
            ));
        }
        st.connected_clients += 1;
        st.last_empty_at = None;
        st.state_version += 1;
        let initial_frame = self.build_frame_locked(&mut st);
        let json = Arc::new(serde_json::to_string(&initial_frame).unwrap_or_default());
        let rx = self.frame_tx.subscribe();
        drop(st);
        self.wake.notify_one();
        Ok((rx, json))
    }

    pub fn detach_client(&self) {
        let mut st = self.state.lock().unwrap();
        st.connected_clients = st.connected_clients.saturating_sub(1);
        if st.connected_clients == 0 {
            st.last_empty_at = Some(Instant::now());
        }
        st.state_version += 1;
        drop(st);
        self.wake.notify_one();
    }

    pub fn is_idle_expired(&self, timeout: Duration) -> bool {
        let st = self.state.lock().unwrap();
        st.connected_clients == 0 && st.last_empty_at.is_some_and(|t| t.elapsed() >= timeout)
    }

    pub fn close_all_sessions(&self) {
        if let Some(tx) = self.shutdown_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        let mut st = self.state.lock().unwrap();
        let ids: Vec<SessionId> = st.fleet.sessions.iter().map(|s| s.id).collect();
        for id in ids {
            st.fleet.close_session(id);
        }
        for (_, mut pending) in std::mem::take(&mut st.pending_host_keys) {
            if let Some(reply) = pending.reply.take() {
                let _ = reply.send(HostKeyDecision::Reject);
            }
        }
    }

    /// Snapshot current scope & target count (primarily for tests/diagnostics).
    pub fn debug_scope(&self) -> (BroadcastScope, Vec<SessionId>) {
        let st = self.state.lock().unwrap();
        (st.fleet.scope.clone(), st.fleet.target_session_ids())
    }

    /// Process a client WebSocket message. Returns optional direct reply messages for this client.
    pub fn handle_client_msg(
        &self,
        remote_user: &str,
        read_only: bool,
        msg: ClientMsg,
        rt: &tokio::runtime::Handle,
    ) -> Vec<ServerMsg> {
        let mut direct_replies = Vec::new();
        let mut mutated = false;

        match msg {
            ClientMsg::Ping { ts } => {
                direct_replies.push(ServerMsg::Pong { ts });
                return direct_replies;
            }
            ClientMsg::LauncherQuery { query } => {
                let st = self.state.lock().unwrap();
                let items = query_launcher(&st.fleet, &query)
                    .into_iter()
                    .map(|item| match item.action {
                        LauncherAction::FocusSession(id) => WireLauncherItem {
                            label: item.label,
                            detail: item.detail,
                            kind: "focus".to_string(),
                            session_id: Some(id.0),
                            session_ids: None,
                            host: None,
                        },
                        LauncherAction::TargetSessions(ids) => WireLauncherItem {
                            label: item.label,
                            detail: item.detail,
                            kind: "target".to_string(),
                            session_id: None,
                            session_ids: Some(ids.into_iter().map(|i| i.0).collect()),
                            host: None,
                        },
                        LauncherAction::ToggleInlineDiff => WireLauncherItem {
                            label: item.label,
                            detail: "Alt+D".to_string(),
                            kind: "toggle_diff".to_string(),
                            session_id: None,
                            session_ids: None,
                            host: None,
                        },
                        LauncherAction::ToggleNormalize => WireLauncherItem {
                            label: item.label,
                            detail: "Alt+N".to_string(),
                            kind: "toggle_normalize".to_string(),
                            session_id: None,
                            session_ids: None,
                            host: None,
                        },
                        LauncherAction::ToggleTheme => WireLauncherItem {
                            label: item.label,
                            detail: "Alt+T".to_string(),
                            kind: "toggle_theme".to_string(),
                            session_id: None,
                            session_ids: None,
                            host: None,
                        },
                        LauncherAction::ReconnectTargets => WireLauncherItem {
                            label: item.label,
                            detail: "Alt+R".to_string(),
                            kind: "reconnect_targets".to_string(),
                            session_id: None,
                            session_ids: None,
                            host: None,
                        },
                        LauncherAction::ForceReconnectFocused => WireLauncherItem {
                            label: item.label,
                            detail: item.detail,
                            kind: "force_reconnect_focused".to_string(),
                            session_id: None,
                            session_ids: None,
                            host: None,
                        },
                        LauncherAction::CloseFocusedPane => WireLauncherItem {
                            label: item.label,
                            detail: "Close active pane".to_string(),
                            kind: "close_focused".to_string(),
                            session_id: None,
                            session_ids: None,
                            host: None,
                        },
                        LauncherAction::ConnectNewHost(host) => WireLauncherItem {
                            label: item.label,
                            detail: item.detail,
                            kind: "connect_host".to_string(),
                            session_id: None,
                            session_ids: None,
                            host: Some(host),
                        },
                        LauncherAction::ShowHelp => WireLauncherItem {
                            label: item.label,
                            detail: "F1".to_string(),
                            kind: "show_help".to_string(),
                            session_id: None,
                            session_ids: None,
                            host: None,
                        },
                    })
                    .collect();
                direct_replies.push(ServerMsg::LauncherResults { query, items });
                return direct_replies;
            }
            ClientMsg::SearchQuery { query } => {
                let st = self.state.lock().unwrap();
                let matches = st
                    .fleet
                    .search_scrollback(&query)
                    .into_iter()
                    .map(|m| WireSearchMatch {
                        session_id: m.session_id.0,
                        host_alias: m.host_alias,
                        match_count: m.match_count,
                        sample_lines: m.matching_lines.into_iter().take(5).collect(),
                    })
                    .collect();
                direct_replies.push(ServerMsg::SearchResults { query, matches });
                return direct_replies;
            }
            _ if read_only => {
                // Read-only observers cannot mutate server session state or send input.
                if !matches!(msg, ClientMsg::Viewport { .. }) {
                    direct_replies.push(ServerMsg::Toast {
                        level: "warn".to_string(),
                        message: "Read-only observer mode: input and control actions are disabled"
                            .to_string(),
                    });
                }
                return direct_replies;
            }
            ClientMsg::Input { data } => {
                // Never log keystrokes!
                let st = self.state.lock().unwrap();
                st.fleet.send_raw_bytes(data.as_bytes());
                return direct_replies;
            }
            ClientMsg::ClearScreen => {
                let st = self.state.lock().unwrap();
                for session in &st.fleet.sessions {
                    // `Streaming` only means recent output; a host at an idle prompt is `Idle`.
                    // Skip password prompts so the ^L can't end up in a password.
                    if matches!(
                        session.connection_state(),
                        ConnectionState::Idle | ConnectionState::Streaming
                    ) {
                        st.fleet.send_raw_bytes_to(session.id, b"\x0c");
                    }
                }
                return direct_replies;
            }
            ClientMsg::Paste { text } => {
                // Never log pasted content (could be secrets/passwords).
                let st = self.state.lock().unwrap();
                let targets = st.fleet.target_session_ids();
                let bracketed = format!("\x1b[200~{text}\x1b[201~");
                for id in targets {
                    let use_bp = st.fleet.session(id).is_some_and(|s| s.is_bracketed_paste());
                    if use_bp {
                        st.fleet.send_raw_bytes_to(id, bracketed.as_bytes());
                    } else {
                        st.fleet.send_raw_bytes_to(id, text.as_bytes());
                    }
                }
                return direct_replies;
            }
            ClientMsg::Viewport {
                width,
                height,
                cell_w,
                cell_h,
                wall_width,
                wall_height,
            } => {
                let mut st = self.state.lock().unwrap();
                let new_vp = ViewportMetrics {
                    width: width.clamp(320.0, 7680.0),
                    height: height.clamp(240.0, 4320.0),
                    cell_w: cell_w.clamp(4.0, 40.0),
                    cell_h: cell_h.clamp(8.0, 80.0),
                    wall_width: wall_width
                        .filter(|w| w.is_finite() && *w > 16.0)
                        .map(|w| w.clamp(60.0, 7680.0)),
                    wall_height: wall_height
                        .filter(|h| h.is_finite() && *h > 16.0)
                        .map(|h| h.clamp(60.0, 4320.0)),
                };
                let opt_diff = |a: Option<f32>, b: Option<f32>| match (a, b) {
                    (Some(x), Some(y)) => (x - y).abs() > 1.0,
                    (None, None) => false,
                    _ => true,
                };
                if (st.viewport.width - new_vp.width).abs() > 1.0
                    || (st.viewport.height - new_vp.height).abs() > 1.0
                    || (st.viewport.cell_w - new_vp.cell_w).abs() > 0.1
                    || (st.viewport.cell_h - new_vp.cell_h).abs() > 0.1
                    || opt_diff(st.viewport.wall_width, new_vp.wall_width)
                    || opt_diff(st.viewport.wall_height, new_vp.wall_height)
                {
                    st.viewport = new_vp;
                    if st.fleet.view_mode == ViewMode::Merge {
                        st.merge_dirty = true;
                    }
                    mutated = true;
                }
            }
            ClientMsg::SetViewMode { mode } => {
                let mut st = self.state.lock().unwrap();
                let vm: ViewMode = mode.into();
                if st.fleet.view_mode != vm || st.fleet.zoomed.is_some() {
                    st.fleet.view_mode = vm;
                    st.fleet.zoomed = None;
                    st.grid_page = 0;
                    if vm == ViewMode::Merge {
                        st.merge_dirty = true;
                    }
                    mutated = true;
                }
            }
            ClientMsg::Focus { session_id } => {
                let mut st = self.state.lock().unwrap();
                let sid = SessionId(session_id);
                if st.fleet.session(sid).is_some() {
                    st.fleet.focused = Some(sid);
                    if st.fleet.zoomed.is_some() {
                        st.fleet.zoomed = Some(sid);
                    }
                    sync_page_to_focused(&mut st);
                    mutated = true;
                }
            }
            ClientMsg::MoveFocus { direction } => {
                let mut st = self.state.lock().unwrap();
                if move_focus(&mut st, &direction) {
                    mutated = true;
                }
            }
            ClientMsg::ToggleZoom { session_id } => {
                let mut st = self.state.lock().unwrap();
                if let Some(id) = session_id {
                    let sid = SessionId(id);
                    if st.fleet.session(sid).is_some() {
                        st.fleet.focused = Some(sid);
                    }
                }
                st.fleet.toggle_zoom();
                if st.fleet.view_mode == ViewMode::Merge {
                    st.merge_dirty = true;
                }
                mutated = true;
            }
            ClientMsg::SetScope { scope } => {
                let mut st = self.state.lock().unwrap();
                match scope {
                    WireScopeAction::Single => st.fleet.scope = BroadcastScope::Single,
                    WireScopeAction::All => st.fleet.scope = BroadcastScope::All,
                    WireScopeAction::Cycle => st.fleet.cycle_broadcast_scope(),
                    WireScopeAction::Subset { ids } => {
                        let set: BTreeSet<SessionId> = ids
                            .into_iter()
                            .map(SessionId)
                            .filter(|id| st.fleet.session(*id).is_some())
                            .collect();
                        if let Some(&first) = set.iter().next() {
                            st.fleet.focused = Some(first);
                        }
                        st.fleet.scope = BroadcastScope::Subset(set);
                    }
                    WireScopeAction::ToggleSubset { ids } => {
                        let valid: Vec<SessionId> = ids
                            .into_iter()
                            .map(SessionId)
                            .filter(|id| st.fleet.session(*id).is_some())
                            .collect();
                        if !valid.is_empty() {
                            match &mut st.fleet.scope {
                                BroadcastScope::Subset(set) => {
                                    let all_present = valid.iter().all(|id| set.contains(id));
                                    if all_present {
                                        for id in &valid {
                                            set.remove(id);
                                        }
                                    } else {
                                        for id in &valid {
                                            set.insert(*id);
                                        }
                                    }
                                }
                                _ => {
                                    let mut set = BTreeSet::new();
                                    if let Some(f) = st.fleet.focused {
                                        set.insert(f);
                                    }
                                    for id in valid {
                                        set.insert(id);
                                    }
                                    st.fleet.scope = BroadcastScope::Subset(set);
                                }
                            }
                        }
                    }
                }
                mutated = true;
            }
            ClientMsg::ApplyFilter { filter } => {
                let mut st = self.state.lock().unwrap();
                let count = st.fleet.apply_target_filter(filter.into());
                if count == 0 {
                    direct_replies.push(ServerMsg::Toast {
                        level: "info".to_string(),
                        message: format!("No hosts match filter '{filter:?}'"),
                    });
                } else {
                    sync_page_to_focused(&mut st);
                    mutated = true;
                }
            }
            ClientMsg::ToggleDiff => {
                let mut st = self.state.lock().unwrap();
                st.show_diff = !st.show_diff;
                mutated = true;
            }
            ClientMsg::ToggleNormalize => {
                let mut st = self.state.lock().unwrap();
                st.fleet.normalize_diff = !st.fleet.normalize_diff;
                if st.fleet.view_mode == ViewMode::Merge {
                    st.merge_dirty = true;
                }
                mutated = true;
            }
            ClientMsg::SetPage { page } => {
                let mut st = self.state.lock().unwrap();
                st.grid_page = page;
                mutated = true;
            }
            ClientMsg::StepPage { delta } => {
                let mut st = self.state.lock().unwrap();
                let next = (st.grid_page as isize + delta).max(0) as usize;
                st.grid_page = next;
                mutated = true;
            }
            ClientMsg::Scroll { session_id, action } => {
                let mut st = self.state.lock().unwrap();
                let sid = SessionId(session_id);
                if let Some(session) = st.fleet.session(sid) {
                    let act = match action {
                        WireScrollAction::Delta { lines } => ScrollAction::Delta(lines),
                        WireScrollAction::Top => ScrollAction::Top,
                        WireScrollAction::Bottom => ScrollAction::Bottom,
                    };
                    session.inner.lock().unwrap().terminal.scroll_viewport(act);
                    if st.fleet.view_mode == ViewMode::Merge {
                        st.merge_dirty = true;
                    }
                    mutated = true;
                }
            }
            ClientMsg::Reconnect { session_id, force } => {
                let st = self.state.lock().unwrap();
                let ids: Vec<SessionId> = if let Some(id) = session_id {
                    vec![SessionId(id)]
                } else {
                    st.fleet.target_session_ids()
                };
                let mut reconnected = 0usize;
                for id in ids {
                    let should = st.fleet.session(id).is_some_and(|s| {
                        force || matches!(s.connection_state(), ConnectionState::Disconnected(_))
                    });
                    if should {
                        let alias = st
                            .fleet
                            .session(id)
                            .map(|s| s.host.alias.clone())
                            .unwrap_or_default();
                        st.fleet.spawn_reconnect_session(rt, id);
                        self.audit.log(
                            remote_user,
                            &self.fleet_name,
                            Some(&alias),
                            AuditEvent::HostReconnect,
                            None,
                        );
                        reconnected += 1;
                    }
                }
                if reconnected > 0 {
                    mutated = true;
                } else {
                    direct_replies.push(ServerMsg::Toast {
                        level: "info".to_string(),
                        message: "No disconnected target hosts to reconnect".to_string(),
                    });
                }
            }
            ClientMsg::ClosePane { session_id } => {
                let mut st = self.state.lock().unwrap();
                let sid = SessionId(session_id);
                let alias = st.fleet.session(sid).map(|s| s.host.alias.clone());
                if st.fleet.close_session(sid) {
                    st.last_conn_states.remove(&sid);
                    if st.fleet.view_mode == ViewMode::Merge {
                        st.merge_dirty = true;
                    }
                    if let Some(a) = alias {
                        self.audit.log(
                            remote_user,
                            &self.fleet_name,
                            Some(&a),
                            AuditEvent::HostClose,
                            None,
                        );
                    }
                    mutated = true;
                }
            }
            ClientMsg::ConnectHost { target } => {
                let trimmed = target.trim();
                if !trimmed.is_empty() {
                    let entry = if self.is_local {
                        HostEntry {
                            alias: trimmed.to_string(),
                            hostname: "127.0.0.1".to_string(),
                            port: 22,
                            user: "local".to_string(),
                            tags: vec!["local".to_string()],
                            identity_files: Vec::new(),
                            proxy_jump: Vec::new(),
                            proxy_command: None,
                            user_known_hosts_file: None,
                            keepalive_interval_secs: 30,
                        }
                    } else {
                        self.inventory
                            .resolve_single_host(trimmed, &self.fleet_name)
                    };
                    if let Ok(mut map) = self.host_aliases.write() {
                        let list = map.entry(entry.hostname.clone()).or_default();
                        if !list.contains(&entry.alias) {
                            list.push(entry.alias.clone());
                        }
                    }
                    let alias = entry.alias.clone();
                    let mut st = self.state.lock().unwrap();
                    match st.fleet.add_and_connect_host(rt, entry) {
                        Ok(id) => {
                            st.last_conn_states.insert(id, false);
                            if st.fleet.view_mode == ViewMode::Merge {
                                st.merge_dirty = true;
                            }
                            sync_page_to_focused(&mut st);
                            self.audit.log(
                                remote_user,
                                &self.fleet_name,
                                Some(&alias),
                                AuditEvent::HostConnect,
                                Some("added dynamically"),
                            );
                            mutated = true;
                        }
                        Err(e) => {
                            direct_replies.push(ServerMsg::Error {
                                message: format!("Failed to add host '{trimmed}': {e}"),
                            });
                        }
                    }
                }
            }
            ClientMsg::HostKeyReply {
                challenge_id,
                decision,
            } => {
                let mut st = self.state.lock().unwrap();
                if let Some(mut pending) = st.pending_host_keys.remove(&challenge_id) {
                    let (hk_decision, label) = match decision {
                        WireHostKeyDecision::TrustAndSave => {
                            (HostKeyDecision::TrustAndSave, "trust_and_save")
                        }
                        WireHostKeyDecision::TrustOnce => {
                            (HostKeyDecision::TrustOnce, "trust_once")
                        }
                        WireHostKeyDecision::Reject => (HostKeyDecision::Reject, "reject"),
                    };
                    if let Some(reply) = pending.reply.take() {
                        let _ = reply.send(hk_decision);
                    }
                    self.audit.log(
                        remote_user,
                        &self.fleet_name,
                        Some(&pending.host),
                        AuditEvent::HostKeyDecision,
                        Some(label),
                    );
                    mutated = true;
                }
            }
        }

        if mutated {
            {
                let mut st = self.state.lock().unwrap();
                st.state_version += 1;
            }
            self.wake.notify_one();
        }
        direct_replies
    }

    fn maybe_publish_frame(&self) {
        let mut st = self.state.lock().unwrap();
        self.audit_connection_transitions(&mut st);

        if st.connected_clients == 0 {
            return;
        }

        // Check if Merge debounce timer has elapsed and needs a rebuild even without new output.
        let merge_due = st.fleet.view_mode == ViewMode::Merge
            && st.fleet.zoomed.is_none()
            && (st.merge_dirty
                || ((
                    st.fleet.output_version(),
                    st.fleet.focused,
                    st.fleet.normalize_diff,
                ) != st.last_merge_sig
                    && (st
                        .fleet
                        .sessions
                        .iter()
                        .all(|s| s.last_output_at().elapsed() >= MERGE_QUIET_DEBOUNCE)
                        || st.merge_last_rebuilt.elapsed() >= MERGE_MAX_DEBOUNCE)));

        let streaming_count = st
            .fleet
            .sessions
            .iter()
            .filter(|s| matches!(s.connection_state(), ConnectionState::Streaming))
            .count() as u64;

        // Combine output_version, state_version, streaming_count, and merge_due into change signature
        let sig = st
            .fleet
            .output_version()
            .wrapping_mul(1_000_003)
            .wrapping_add(st.state_version.wrapping_mul(97))
            .wrapping_add(streaming_count.wrapping_mul(13));
        let prev = self.last_pushed_sig.load(Ordering::Relaxed);
        if sig == prev && !merge_due {
            return;
        }
        self.last_pushed_sig.store(sig, Ordering::Relaxed);

        let frame = self.build_frame_locked(&mut st);
        if let Ok(json) = serde_json::to_string(&frame) {
            let _ = self.frame_tx.send(Arc::new(json));
        }
    }

    fn audit_connection_transitions(&self, st: &mut RoomState) {
        for s in &st.fleet.sessions {
            let now_conn = s.connection_state().is_connected();
            let prev = st.last_conn_states.get(&s.id).copied().unwrap_or(false);
            if now_conn != prev {
                st.last_conn_states.insert(s.id, now_conn);
                let event = if now_conn {
                    AuditEvent::HostConnect
                } else {
                    AuditEvent::HostDisconnect
                };
                self.audit
                    .log("system", &self.fleet_name, Some(&s.host.alias), event, None);
            }
        }
    }

    fn build_frame_locked(&self, st: &mut RoomState) -> ServerMsg {
        st.frame_seq += 1;
        let vp = st.viewport;
        let ids: Vec<SessionId> = st.fleet.sessions.iter().map(|s| s.id).collect();
        let (eff_cols, eff_rows) = effective_grid_limits(vp);

        // Cap Merge layout at 2x2 per page to match stable 2x2 PTY dimensions
        let (layout_cols, layout_rows) = if st.fleet.view_mode == ViewMode::Merge {
            (eff_cols.clamp(1, 2), eff_rows.clamp(1, 2))
        } else {
            (eff_cols, eff_rows)
        };

        // In Merge view (not zoomed), keep all PTYs at stable 2x2 cell geometry BEFORE grouping
        // so merging/splitting never triggers SIGWINCH reflow storms.
        if st.fleet.view_mode == ViewMode::Merge && st.fleet.zoomed.is_none() {
            let (mw, mh) = grid_cell_content_size(vp, layout_cols, layout_rows);
            if resize_sessions_to(&st.fleet, &ids, mw, mh, vp.cell_w, vp.cell_h) {
                st.merge_dirty = true;
            }
        }

        // Compute Merge groups (with 300ms quiet / 2.5s max debounce)
        let mut pre_snaps: HashMap<SessionId, RenderSnapshot> = HashMap::new();
        let display_ids: Vec<SessionId> = if st.fleet.view_mode == ViewMode::Merge
            && st.fleet.zoomed.is_none()
        {
            let active_set: BTreeSet<SessionId> = ids.iter().copied().collect();
            let membership_changed = st.merged_group_order.is_empty()
                || st
                    .merged_groups
                    .values()
                    .flatten()
                    .copied()
                    .collect::<BTreeSet<_>>()
                    != active_set;
            let any_merged_member_invalid = st.merged_groups.values().any(|members| {
                members.len() > 1
                    && members.iter().any(|&sid| {
                        st.fleet.session(sid).is_none_or(|s| {
                            !s.connection_state().is_connected() || s.is_scrolled_back()
                        })
                    })
            });
            let merge_sig = (
                st.fleet.output_version(),
                st.fleet.focused,
                st.fleet.normalize_diff,
            );
            let data_changed = merge_sig != st.last_merge_sig;
            let any_recent_output = data_changed
                && st
                    .fleet
                    .sessions
                    .iter()
                    .any(|s| s.last_output_at().elapsed() < MERGE_QUIET_DEBOUNCE);
            let max_debounce_elapsed =
                data_changed && st.merge_last_rebuilt.elapsed() >= MERGE_MAX_DEBOUNCE;

            if st.merge_dirty
                || membership_changed
                || any_merged_member_invalid
                || (data_changed && (!any_recent_output || max_debounce_elapsed))
            {
                st.merged_groups.clear();
                st.merged_group_order.clear();
                let mut groupable_ids = Vec::new();
                let mut standalone_ids = Vec::new();
                for s in &st.fleet.sessions {
                    if s.connection_state().is_connected()
                        && !s.is_scrolled_back()
                        && let Some(snap) = s.snapshot()
                    {
                        pre_snaps.insert(s.id, snap);
                        groupable_ids.push(s.id);
                    } else {
                        standalone_ids.push(s.id);
                    }
                }
                let lines_input: Vec<PaneLines<'_>> = groupable_ids
                    .iter()
                    .filter_map(|&sid| {
                        let s = st.fleet.session(sid)?;
                        let snap = pre_snaps.get(&sid)?;
                        Some(PaneLines {
                            session_id: sid,
                            alias: s.host.alias.as_str(),
                            hostname: s.host.hostname.as_str(),
                            lines: snap.rows_data.iter().map(row_to_string).collect(),
                        })
                    })
                    .collect();
                let groups =
                    group_identical_panes(&lines_input, st.fleet.focused, st.fleet.normalize_diff);
                let mut reps = Vec::with_capacity(groups.len() + standalone_ids.len());
                for g in groups {
                    reps.push(g.representative);
                    st.merged_groups.insert(g.representative, g.members);
                }
                for sid in standalone_ids {
                    reps.push(sid);
                    st.merged_groups.insert(sid, vec![sid]);
                }
                st.merged_group_order = reps;
                st.merge_dirty = false;
                st.merge_last_rebuilt = Instant::now();
                st.last_merge_sig = merge_sig;
            }
            st.merged_group_order.clone()
        } else {
            st.merged_groups.clear();
            st.merged_group_order.clear();
            ids.clone()
        };

        // Determine visible pane IDs and pagination
        let (visible_ids, current_page, total_pages, grid_cols, grid_rows) = if let Some(z) =
            st.fleet.zoomed.filter(|z| st.fleet.session(*z).is_some())
        {
            (vec![z], 0, 1, 1, 1)
        } else if display_ids.is_empty() {
            (Vec::new(), 0, 1, 1, 1)
        } else {
            match st.fleet.view_mode {
                ViewMode::FocusFilmstrip => {
                    let active = st
                        .fleet
                        .focused
                        .filter(|f| st.fleet.session(*f).is_some())
                        .unwrap_or(display_ids[0]);
                    (vec![active], 0, 1, 1, 1)
                }
                ViewMode::Grid | ViewMode::Merge => {
                    let per_page = (layout_cols * layout_rows).max(1);
                    let total_pages = display_ids.len().div_ceil(per_page).max(1);
                    let current_page = st.grid_page.min(total_pages - 1);
                    st.grid_page = current_page;
                    let start = current_page * per_page;
                    let end = (start + per_page).min(display_ids.len());
                    let vis = display_ids[start..end].to_vec();
                    let (c, r) = if total_pages > 1 {
                        (layout_cols, layout_rows)
                    } else {
                        let n = vis.len().max(1);
                        let min_cols = n.div_ceil(layout_rows).max(1);
                        let cols = ((n as f32).sqrt().ceil() as usize).clamp(min_cols, layout_cols);
                        let rows = n.div_ceil(cols).max(1);
                        (cols, rows)
                    };
                    (vis, current_page, total_pages, c, r)
                }
            }
        };

        // Sync terminal dimensions for non-Merge modes (and zoomed Merge)
        if !(st.fleet.view_mode == ViewMode::Merge && st.fleet.zoomed.is_none()) {
            let (cw_px, ch_px) = if st.fleet.zoomed.is_some() {
                grid_cell_content_size(vp, 1, 1)
            } else if st.fleet.view_mode == ViewMode::FocusFilmstrip {
                focus_pane_content_size(vp)
            } else {
                grid_cell_content_size(vp, grid_cols, grid_rows)
            };
            let resized = if let Some(z) = st.fleet.zoomed {
                resize_sessions_to(&st.fleet, &[z], cw_px, ch_px, vp.cell_w, vp.cell_h)
            } else {
                resize_sessions_to(&st.fleet, &ids, cw_px, ch_px, vp.cell_w, vp.cell_h)
            };
            if resized {
                pre_snaps.clear();
            }
        }

        // Snapshot visible panes + connected sessions needed for fleet-wide viewport diff
        let mut snaps: HashMap<SessionId, RenderSnapshot> = pre_snaps;
        for &sid in &visible_ids {
            if !snaps.contains_key(&sid)
                && let Some(snap) = st.fleet.session(sid).and_then(|s| s.snapshot())
            {
                snaps.insert(sid, snap);
            }
        }

        // Fleet-wide viewport diff across connected, non-scrolled sessions (up to 64)
        let mut diff_ids: Vec<SessionId> = Vec::new();
        for s in &st.fleet.sessions {
            if diff_ids.len() >= DIFF_MAX_PANES {
                break;
            }
            if s.connection_state().is_connected() && !s.is_scrolled_back() {
                if !snaps.contains_key(&s.id)
                    && let Some(snap) = s.snapshot()
                {
                    snaps.insert(s.id, snap);
                }
                if snaps.contains_key(&s.id) {
                    diff_ids.push(s.id);
                }
            }
        }

        let diff_input: Vec<PaneLines<'_>> = diff_ids
            .iter()
            .filter_map(|&sid| {
                let s = st.fleet.session(sid)?;
                let snap = snaps.get(&sid)?;
                Some(PaneLines {
                    session_id: sid,
                    alias: s.host.alias.as_str(),
                    hostname: s.host.hostname.as_str(),
                    lines: snap.rows_data.iter().map(row_to_string).collect(),
                })
            })
            .collect();

        let vp_diff = compute_viewport_diff(&diff_input, st.fleet.focused, st.fleet.normalize_diff);
        let mut diff_map: HashMap<SessionId, PaneDiff> = HashMap::new();
        for (p, pd) in diff_input.iter().zip(vp_diff.per_pane) {
            diff_map.insert(p.session_id, pd);
        }

        // Build per-session metadata & filter counts
        let targeted: BTreeSet<SessionId> = st.fleet.target_session_ids().into_iter().collect();
        let mut filter_counts = WireFilterCounts {
            outliers: vp_diff.outlier_ids.len(),
            ..Default::default()
        };

        let sessions_meta: Vec<WireSessionMeta> = st
            .fleet
            .sessions
            .iter()
            .map(|s| {
                let conn = s.connection_state();
                let disconnect_reason = match &conn {
                    ConnectionState::Disconnected(r) => {
                        filter_counts.disconnected += 1;
                        r.clone()
                    }
                    ConnectionState::WaitingForInput => {
                        filter_counts.waiting += 1;
                        None
                    }
                    _ => None,
                };
                let exit_code = s.last_exit_code();
                if matches!(exit_code, Some(c) if c != 0) {
                    filter_counts.failed += 1;
                }
                let sb = s.scrollbar();
                let diff_rows = diff_map.get(&s.id).map(|d| d.diff_row_count).unwrap_or(0);
                WireSessionMeta {
                    id: s.id.0,
                    alias: s.host.alias.clone(),
                    hostname: s.host.hostname.clone(),
                    port: s.host.port,
                    user: s.host.user.clone(),
                    tags: s.host.tags.clone(),
                    state: conn.label().to_ascii_lowercase(),
                    disconnect_reason,
                    exit_code,
                    waiting_password: matches!(conn, ConnectionState::WaitingForInput),
                    diff_rows,
                    is_outlier: vp_diff.outlier_ids.contains(&s.id),
                    is_targeted: targeted.contains(&s.id),
                    is_scrolled_back: s.is_scrolled_back(),
                    scrollbar: WireScrollbar {
                        total: sb.total,
                        offset: sb.offset,
                        len: sb.len,
                    },
                }
            })
            .collect();

        // Encode ONLY visible panes!
        let panes: Vec<WirePaneSnapshot> = visible_ids
            .iter()
            .filter_map(|&sid| {
                let snap = snaps.get(&sid)?;
                let group_members = st
                    .merged_groups
                    .get(&sid)
                    .map(|m| m.iter().map(|i| i.0).collect())
                    .unwrap_or_else(|| vec![sid.0]);
                let row_diff_spans = if st.show_diff {
                    diff_map
                        .get(&sid)
                        .map(|pd| {
                            pd.row_spans
                                .iter()
                                .map(|opt| {
                                    opt.as_ref()
                                        .map(|spans| spans.iter().map(|&(a, b)| [a, b]).collect())
                                })
                                .collect()
                        })
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                Some(encode_snapshot(sid.0, group_members, snap, row_diff_spans))
            })
            .collect();

        let pending_host_keys: Vec<WireHostKeyChallenge> = st
            .pending_host_keys
            .values()
            .map(|p| WireHostKeyChallenge {
                challenge_id: p.challenge_id,
                host: p.host.clone(),
                port: p.port,
                fingerprint: p.fingerprint.clone(),
            })
            .collect();

        ServerMsg::Frame {
            seq: st.frame_seq,
            view_mode: WireViewMode::from(st.fleet.view_mode),
            focused: st.fleet.focused.map(|id| id.0),
            zoomed: st.fleet.zoomed.map(|id| id.0),
            scope: WireScope::from(&st.fleet.scope),
            show_diff: st.show_diff,
            normalize_diff: st.fleet.normalize_diff,
            current_page,
            total_pages,
            layout_cols: grid_cols,
            layout_rows: grid_rows,
            clients: st.connected_clients,
            filter_counts,
            sessions: sessions_meta,
            panes,
            pending_host_keys,
        }
    }
}

fn wall_body_size(vp: ViewportMetrics) -> (f32, f32) {
    let body_w = vp.wall_width.unwrap_or(vp.width - 2.0 * PANE_GAP).max(1.0);
    let body_h = vp
        .wall_height
        .unwrap_or(vp.height - TOP_HUD_HEIGHT - 2.0 * PANE_GAP)
        .max(1.0);
    (body_w, body_h)
}

fn effective_grid_limits(vp: ViewportMetrics) -> (usize, usize) {
    let (body_w, body_h) = wall_body_size(vp);
    let min_pane_w = 34.0 * vp.cell_w.max(1.0) + 24.0;
    let min_pane_h = 8.0 * vp.cell_h.max(1.0) + PANE_HEADER_HEIGHT + 14.0;
    let cols = (((body_w + PANE_GAP) / (min_pane_w + PANE_GAP)).floor() as usize).clamp(1, 4);
    let rows = (((body_h + PANE_GAP) / (min_pane_h + PANE_GAP)).floor() as usize).clamp(1, 3);
    (cols, rows)
}

fn grid_cell_content_size(vp: ViewportMetrics, cols: usize, rows: usize) -> (f32, f32) {
    let (body_w, body_h) = wall_body_size(vp);
    let c = cols.max(1);
    let r = rows.max(1);
    let cell_w = ((body_w - PANE_GAP * (c.saturating_sub(1) as f32)) / c as f32).max(60.0);
    let cell_h = ((body_h - PANE_GAP * (r.saturating_sub(1) as f32)) / r as f32).max(60.0);
    (
        (cell_w - 20.0).max(16.0),
        (cell_h - PANE_HEADER_HEIGHT - 12.0).max(16.0),
    )
}

fn focus_pane_content_size(vp: ViewportMetrics) -> (f32, f32) {
    let (body_w, body_h) = wall_body_size(vp);
    // When `wall_width` is reported by the browser, `#pane-wall` already excludes the sidebar.
    let main_w = if vp.wall_width.is_some() {
        body_w.max(60.0)
    } else {
        let strip_w = FILMSTRIP_WIDTH.min(body_w * 0.35);
        (body_w - strip_w - PANE_GAP).max(60.0)
    };
    (
        (main_w - 20.0).max(16.0),
        (body_h - PANE_HEADER_HEIGHT - 12.0).max(16.0),
    )
}

fn resize_sessions_to(
    fleet: &FleetManager,
    ids: &[SessionId],
    content_w: f32,
    content_h: f32,
    cell_w: f32,
    cell_h: f32,
) -> bool {
    let cols = ((content_w / cell_w.max(1.0)).floor() as u16).clamp(16, 400);
    let rows = ((content_h / cell_h.max(1.0)).floor() as u16).clamp(4, 160);
    let target = PtySize {
        cols,
        rows,
        pixel_width: content_w.round().clamp(0.0, u16::MAX as f32) as u16,
        pixel_height: content_h.round().clamp(0.0, u16::MAX as f32) as u16,
    };
    let cw = cell_w.round().max(1.0) as u32;
    let ch = cell_h.round().max(1.0) as u32;
    let mut changed = false;
    for &id in ids {
        if let Some(session) = fleet.session(id) {
            let cur = session.inner.lock().unwrap().pty_size;
            if cur.cols != target.cols || cur.rows != target.rows {
                fleet.resize_session(id, target, cw, ch);
                // Resizing queues an in-band size report (`CSI 48 ; rows ; cols ; h ; w t`) when
                // the app enabled DEC mode 2048. Neovim relies on it and ignores SIGWINCH, so send
                // it to the PTY now instead of leaving it queued until the next output batch.
                let replies = session.inner.lock().unwrap().terminal.take_pty_replies();
                for reply in replies {
                    fleet.send_raw_bytes_to(id, &reply);
                }
                changed = true;
            }
        }
    }
    changed
}

fn sync_page_to_focused(st: &mut RoomState) {
    let Some(focused) = st.fleet.focused else {
        return;
    };
    if !matches!(st.fleet.view_mode, ViewMode::Grid | ViewMode::Merge) || st.fleet.zoomed.is_some()
    {
        return;
    }
    let (eff_cols, eff_rows) = effective_grid_limits(st.viewport);
    let (lc, lr) = if st.fleet.view_mode == ViewMode::Merge {
        (eff_cols.clamp(1, 2), eff_rows.clamp(1, 2))
    } else {
        (eff_cols, eff_rows)
    };
    let per_page = (lc * lr).max(1);
    let order: Vec<SessionId> =
        if st.fleet.view_mode == ViewMode::Merge && !st.merged_group_order.is_empty() {
            st.merged_group_order.clone()
        } else {
            st.fleet.sessions.iter().map(|s| s.id).collect()
        };
    let pos = if st.fleet.view_mode == ViewMode::Merge {
        order.iter().position(|rep| {
            *rep == focused
                || st
                    .merged_groups
                    .get(rep)
                    .is_some_and(|m| m.contains(&focused))
        })
    } else {
        order.iter().position(|&id| id == focused)
    };
    if let Some(idx) = pos {
        st.grid_page = idx / per_page;
    }
}

fn move_focus(st: &mut RoomState, direction: &str) -> bool {
    let order: Vec<SessionId> =
        if st.fleet.view_mode == ViewMode::Merge && !st.merged_group_order.is_empty() {
            st.merged_group_order.clone()
        } else {
            st.fleet.sessions.iter().map(|s| s.id).collect()
        };
    if order.is_empty() {
        return false;
    }
    let cur_idx = st
        .fleet
        .focused
        .and_then(|f| order.iter().position(|&id| id == f))
        .unwrap_or(0);

    let (eff_cols, eff_rows) = effective_grid_limits(st.viewport);
    let cols = if st.fleet.view_mode == ViewMode::FocusFilmstrip {
        1
    } else if st.fleet.view_mode == ViewMode::Merge {
        eff_cols.clamp(1, 2).min(order.len().max(1))
    } else {
        let per_page = (eff_cols * eff_rows).max(1);
        if order.len() > per_page {
            eff_cols
        } else {
            let min_c = order.len().div_ceil(eff_rows).max(1);
            ((order.len() as f32).sqrt().ceil() as usize).clamp(min_c, eff_cols)
        }
    };

    let next_idx = match direction {
        "left" => cur_idx.saturating_sub(1),
        "right" => (cur_idx + 1).min(order.len() - 1),
        "up" => cur_idx.saturating_sub(cols),
        "down" => (cur_idx + cols).min(order.len() - 1),
        _ => return false,
    };

    let next_id = order[next_idx];
    if st.fleet.focused != Some(next_id) {
        st.fleet.focused = Some(next_id);
        if st.fleet.zoomed.is_some() {
            st.fleet.zoomed = Some(next_id);
        }
        sync_page_to_focused(st);
        return true;
    }
    false
}

type HostAliasesMap = Arc<RwLock<HashMap<String, Vec<String>>>>;
type SshTransportFactory = Arc<
    dyn Fn(Arc<dyn fleet_transport::HostKeyPrompt>, HostAliasesMap) -> Arc<dyn Transport>
        + Send
        + Sync,
>;

/// Registry of persistent `FleetRoom` sessions across browser refreshes and multi-admin attaches.
pub struct SessionRegistry {
    rooms: AsyncRwLock<BTreeMap<String, Arc<FleetRoom>>>,
    config: Arc<ServerConfig>,
    inventory: Arc<InventoryManager>,
    audit: AuditLogger,
    /// Optional custom SSH transport factory for tests (receives fallback host-key prompt & aliases).
    ssh_transport_override: Option<SshTransportFactory>,
}

impl SessionRegistry {
    pub fn new(
        config: Arc<ServerConfig>,
        inventory: Arc<InventoryManager>,
        audit: AuditLogger,
    ) -> Arc<Self> {
        Arc::new(Self {
            rooms: AsyncRwLock::new(BTreeMap::new()),
            config,
            inventory,
            audit,
            ssh_transport_override: None,
        })
    }

    pub fn with_ssh_transport_override<F>(
        config: Arc<ServerConfig>,
        inventory: Arc<InventoryManager>,
        audit: AuditLogger,
        factory: F,
    ) -> Arc<Self>
    where
        F: Fn(
                Arc<dyn fleet_transport::HostKeyPrompt>,
                Arc<RwLock<HashMap<String, Vec<String>>>>,
            ) -> Arc<dyn Transport>
            + Send
            + Sync
            + 'static,
    {
        Arc::new(Self {
            rooms: AsyncRwLock::new(BTreeMap::new()),
            config,
            inventory,
            audit,
            ssh_transport_override: Some(Arc::new(factory)),
        })
    }

    /// Spawn background idle-room reaper respecting `--session-idle-timeout`.
    pub fn spawn_reaper(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let timeout = Duration::from_secs(this.config.session_idle_timeout_secs.max(1));
            let interval = Duration::from_secs(15).min(timeout);
            loop {
                tokio::time::sleep(interval).await;
                this.reap_idle_rooms(timeout).await;
            }
        })
    }

    pub async fn reap_idle_rooms(&self, timeout: Duration) -> usize {
        let expired_keys: Vec<String> = {
            let guard = self.rooms.read().await;
            guard
                .iter()
                .filter(|(_, r)| r.is_idle_expired(timeout))
                .map(|(k, _)| k.clone())
                .collect()
        };
        let mut reaped = 0;
        if !expired_keys.is_empty() {
            let mut guard = self.rooms.write().await;
            for key in expired_keys {
                if let Some(room) = guard.get(&key)
                    && room.is_idle_expired(timeout)
                    && let Some(removed) = guard.remove(&key)
                {
                    removed.close_all_sessions();
                    self.audit.log(
                        "system",
                        &removed.fleet_name,
                        None,
                        AuditEvent::SessionReap,
                        Some(&removed.room_id),
                    );
                    reaped += 1;
                }
            }
        }
        reaped
    }

    pub async fn list_rooms(&self) -> Vec<RoomSummary> {
        let guard = self.rooms.read().await;
        guard.values().map(|r| r.summary()).collect()
    }

    pub async fn get_or_create_room(
        &self,
        remote_user: &str,
        fleet_name: &str,
        hosts_filter: Option<&[String]>,
    ) -> Result<Arc<FleetRoom>, (axum::http::StatusCode, String)> {
        let room_id = canonical_room_id(fleet_name, hosts_filter);

        // Fast path: reattach to existing persistent room
        if let Some(existing) = self.rooms.read().await.get(&room_id).cloned() {
            return Ok(existing);
        }

        let (is_local, hosts) = self
            .inventory
            .resolve_hosts(fleet_name, hosts_filter)
            .await
            .ok_or_else(|| {
                (
                    axum::http::StatusCode::NOT_FOUND,
                    format!("fleet '{fleet_name}' not found"),
                )
            })?;

        if hosts.is_empty() {
            return Err((
                axum::http::StatusCode::NOT_FOUND,
                format!("no matching hosts in fleet '{fleet_name}'"),
            ));
        }

        let mut guard = self.rooms.write().await;
        if let Some(existing) = guard.get(&room_id).cloned() {
            return Ok(existing);
        }

        if guard.len() >= self.config.max_sessions {
            return Err((
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                format!(
                    "maximum active sessions ({}) reached",
                    self.config.max_sessions
                ),
            ));
        }

        let host_aliases: Arc<RwLock<HashMap<String, Vec<String>>>> =
            Arc::new(RwLock::new(HashMap::new()));

        let (transport, host_key_rx): (
            Arc<dyn Transport>,
            Option<mpsc::UnboundedReceiver<HostKeyChallenge>>,
        ) = if is_local {
            (Arc::new(LocalPtyTransport::default()), None)
        } else {
            let (prompt_tx, prompt_rx) = ChannelHostKeyPrompt::new();
            let fallback: Arc<dyn fleet_transport::HostKeyPrompt> = Arc::new(prompt_tx);
            let known_hosts_path = self
                .config
                .known_hosts
                .clone()
                .unwrap_or_else(KnownHosts::default_path);
            let host_ca_path = self
                .config
                .host_ca
                .exists()
                .then(|| self.config.host_ca.clone());
            let cert_prompt: Arc<dyn fleet_transport::HostKeyPrompt> =
                Arc::new(CertAwareHostKeyPrompt::new(
                    host_ca_path,
                    Some(known_hosts_path.clone()),
                    Arc::clone(&host_aliases),
                    fallback,
                ));

            let transport = if let Some(override_fn) = &self.ssh_transport_override {
                override_fn(cert_prompt, Arc::clone(&host_aliases))
            } else {
                let auth = AuthConfig {
                    use_agent: !self.config.no_ssh_agent,
                    passphrase: None,
                    password: None,
                    allow_none_auth: false,
                };
                let ssh = SshTransport::new(KnownHosts::open(known_hosts_path), cert_prompt, auth)
                    .with_ssh_config(self.inventory.ssh_config().clone());
                Arc::new(ssh)
            };
            (transport, Some(prompt_rx))
        };

        let rt = tokio::runtime::Handle::current();
        let room = FleetRoom::spawn(
            room_id.clone(),
            fleet_name.to_string(),
            is_local,
            hosts,
            transport,
            host_key_rx,
            host_aliases,
            Arc::clone(&self.inventory),
            self.audit.clone(),
            Arc::clone(&self.config),
            &rt,
        )
        .map_err(|e| {
            (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to create fleet session: {e}"),
            )
        })?;

        self.audit.log(
            remote_user,
            fleet_name,
            None,
            AuditEvent::SessionCreate,
            Some(&room_id),
        );
        guard.insert(room_id, Arc::clone(&room));
        Ok(room)
    }

    pub async fn close_all(&self) {
        let mut guard = self.rooms.write().await;
        for (_, room) in std::mem::take(&mut *guard) {
            room.close_all_sessions();
        }
    }
}

pub fn canonical_room_id(fleet_name: &str, hosts_filter: Option<&[String]>) -> String {
    match hosts_filter {
        Some(list) if !list.is_empty() => {
            let mut sorted: Vec<String> = list
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            sorted.sort();
            sorted.dedup();
            if sorted.is_empty() {
                fleet_name.to_string()
            } else {
                format!("{fleet_name}:{}", sorted.join(","))
            }
        }
        _ => fleet_name.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use fleet_transport::{
        ConnectionSpec, TransportError, TransportEvent, TransportHandle, TransportSession,
    };

    type SentLog = Arc<Mutex<Vec<Vec<u8>>>>;

    /// Records every write and echoes it back as output, like a PTY in raw-echo mode.
    struct EchoTransport {
        sent: SentLog,
    }

    struct EchoHandle {
        sent: SentLog,
        evt_tx: mpsc::UnboundedSender<TransportEvent>,
    }

    impl TransportHandle for EchoHandle {
        fn write(&self, data: &[u8]) -> Result<(), TransportError> {
            self.sent.lock().unwrap().push(data.to_vec());
            let _ = self.evt_tx.send(TransportEvent::Data(data.to_vec()));
            Ok(())
        }
        fn resize(&self, _size: PtySize) -> Result<(), TransportError> {
            Ok(())
        }
        fn close(&self) -> Result<(), TransportError> {
            Ok(())
        }
    }

    #[async_trait]
    impl Transport for EchoTransport {
        async fn connect(
            &self,
            _spec: &ConnectionSpec,
            _initial_size: PtySize,
        ) -> Result<TransportSession, TransportError> {
            let (tx, rx) = mpsc::unbounded_channel();
            let handle = Arc::new(EchoHandle {
                sent: Arc::clone(&self.sent),
                evt_tx: tx,
            });
            Ok(TransportSession { handle, events: rx })
        }
    }

    #[tokio::test]
    async fn resize_sends_in_band_size_report_immediately() {
        let sent: SentLog = Arc::new(Mutex::new(Vec::new()));
        let transport = Arc::new(EchoTransport {
            sent: Arc::clone(&sent),
        });
        let host = HostEntry {
            alias: "web-01".to_string(),
            hostname: "web-01.local".to_string(),
            port: 22,
            user: "deploy".to_string(),
            tags: vec![],
            identity_files: vec![],
            proxy_jump: vec![],
            proxy_command: None,
            user_known_hosts_file: None,
            keepalive_interval_secs: 30,
        };
        let mut fleet = FleetManager::new(transport, vec![host], PtySize::default(), 500).unwrap();
        fleet.connect_all().await;
        let id = SessionId(0);

        // The echo enables DEC mode 2048 the way Neovim does at startup.
        fleet.send_raw_bytes_to(id, b"\x1b[?2048h");
        let deadline = Instant::now() + Duration::from_secs(2);
        // Sessions start with `last_output_at` in the past, so this waits for the echo.
        while fleet.session(id).unwrap().last_output_at().elapsed() > Duration::from_secs(1) {
            assert!(Instant::now() < deadline, "mode 2048 never applied");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        sent.lock().unwrap().clear();
        assert!(resize_sessions_to(&fleet, &[id], 960.0, 640.0, 8.0, 16.0));
        assert_eq!(
            sent.lock().unwrap().clone(),
            vec![b"\x1b[48;40;120;640;960t".to_vec()]
        );
    }

    #[test]
    fn wall_dimensions_used_directly_without_double_subtracting_chrome() {
        let vp_fallback = ViewportMetrics {
            width: 1280.0,
            height: 800.0,
            cell_w: 8.0,
            cell_h: 16.0,
            wall_width: None,
            wall_height: None,
        };
        let (fb_w, fb_h) = focus_pane_content_size(vp_fallback);
        assert!(fb_w < 1280.0 - FILMSTRIP_WIDTH);
        assert!(fb_h < 800.0 - TOP_HUD_HEIGHT);

        // When `#pane-wall` is measured directly (e.g. 900x700 with sidebar & search bar open),
        // focus_pane_content_size must not subtract FILMSTRIP_WIDTH or TOP_HUD_HEIGHT again.
        let vp_measured = ViewportMetrics {
            width: 1280.0,
            height: 800.0,
            cell_w: 8.0,
            cell_h: 16.0,
            wall_width: Some(900.0),
            wall_height: Some(700.0),
        };
        let (mw, mh) = focus_pane_content_size(vp_measured);
        assert_eq!(mw, 880.0);
        assert_eq!(mh, 700.0 - PANE_HEADER_HEIGHT - 12.0);
        assert_eq!(grid_cell_content_size(vp_measured, 1, 1), (mw, mh));
    }

    #[tokio::test]
    async fn large_fleet_defaults_to_merge_view_with_normalize() {
        let make_hosts = |n: usize| -> Vec<HostEntry> {
            (0..n)
                .map(|i| HostEntry {
                    alias: format!("host-{i:02}.greece.internal"),
                    hostname: format!("10.99.0.{}", i + 1),
                    port: 22,
                    user: "ops".to_string(),
                    tags: vec![],
                    identity_files: vec![],
                    proxy_jump: vec![],
                    proxy_command: None,
                    user_known_hosts_file: None,
                    keepalive_interval_secs: 30,
                })
                .collect()
        };

        let cfg = Arc::new(ServerConfig::for_testing());
        let inv = Arc::new(InventoryManager::new(Arc::clone(&cfg)));
        let audit = AuditLogger::open(None).unwrap();
        let transport: Arc<dyn Transport> = Arc::new(EchoTransport {
            sent: Arc::new(Mutex::new(Vec::new())),
        });
        let rt = tokio::runtime::Handle::current();

        let small = FleetRoom::spawn(
            "small".to_string(),
            "small".to_string(),
            false,
            make_hosts(4),
            Arc::clone(&transport),
            None,
            Arc::new(RwLock::new(HashMap::new())),
            Arc::clone(&inv),
            audit.clone(),
            Arc::clone(&cfg),
            &rt,
        )
        .unwrap();
        {
            let st = small.state.lock().unwrap();
            assert_eq!(st.fleet.view_mode, ViewMode::Grid);
        }
        small.close_all_sessions();

        let large = FleetRoom::spawn(
            "large".to_string(),
            "large".to_string(),
            false,
            make_hosts(LARGE_FLEET_MERGE_THRESHOLD + 2),
            transport,
            None,
            Arc::new(RwLock::new(HashMap::new())),
            inv,
            audit,
            cfg,
            &rt,
        )
        .unwrap();
        {
            let st = large.state.lock().unwrap();
            assert_eq!(st.fleet.view_mode, ViewMode::Merge);
            assert!(st.fleet.normalize_diff);
        }
        large.close_all_sessions();
    }
}
