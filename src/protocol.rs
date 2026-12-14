//! Multiplexed WebSocket JSON protocol between the Rust server and browser Canvas UI.

use fleet_core::{BroadcastScope, TargetFilter, ViewMode};
use fleet_vt::{CellWidth, CursorStyle, RenderSnapshot, Rgb};
use serde::{Deserialize, Serialize};

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireViewMode {
    Grid,
    Focus,
    Merge,
}

impl From<ViewMode> for WireViewMode {
    fn from(v: ViewMode) -> Self {
        match v {
            ViewMode::Grid => WireViewMode::Grid,
            ViewMode::FocusFilmstrip => WireViewMode::Focus,
            ViewMode::Merge => WireViewMode::Merge,
        }
    }
}

impl From<WireViewMode> for ViewMode {
    fn from(v: WireViewMode) -> Self {
        match v {
            WireViewMode::Grid => ViewMode::Grid,
            WireViewMode::Focus => ViewMode::FocusFilmstrip,
            WireViewMode::Merge => ViewMode::Merge,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WireScope {
    Single,
    Subset { ids: Vec<usize> },
    All,
}

impl From<&BroadcastScope> for WireScope {
    fn from(s: &BroadcastScope) -> Self {
        match s {
            BroadcastScope::Single => WireScope::Single,
            BroadcastScope::Subset(set) => WireScope::Subset {
                ids: set.iter().map(|id| id.0).collect(),
            },
            BroadcastScope::All => WireScope::All,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WireScopeAction {
    Single,
    All,
    Cycle,
    Subset { ids: Vec<usize> },
    ToggleSubset { ids: Vec<usize> },
}

#[derive(Debug, Copy, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireTargetFilter {
    Outliers,
    Failed,
    Disconnected,
    Waiting,
}

impl From<WireTargetFilter> for TargetFilter {
    fn from(f: WireTargetFilter) -> Self {
        match f {
            WireTargetFilter::Outliers => TargetFilter::Outliers,
            WireTargetFilter::Failed => TargetFilter::Failed,
            WireTargetFilter::Disconnected => TargetFilter::Disconnected,
            WireTargetFilter::Waiting => TargetFilter::Waiting,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WireScrollAction {
    Delta { lines: isize },
    Top,
    Bottom,
}

#[derive(Debug, Copy, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireHostKeyDecision {
    TrustAndSave,
    TrustOnce,
    Reject,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMsg {
    Input {
        data: String,
    },
    Paste {
        text: String,
    },
    Viewport {
        width: f32,
        height: f32,
        cell_w: f32,
        cell_h: f32,
        #[serde(default)]
        wall_width: Option<f32>,
        #[serde(default)]
        wall_height: Option<f32>,
    },
    SetViewMode {
        mode: WireViewMode,
    },
    Focus {
        session_id: usize,
    },
    MoveFocus {
        direction: String,
    },
    ToggleZoom {
        session_id: Option<usize>,
    },
    SetScope {
        scope: WireScopeAction,
    },
    ApplyFilter {
        filter: WireTargetFilter,
    },
    ToggleDiff,
    ToggleNormalize,
    SetPage {
        page: usize,
    },
    StepPage {
        delta: isize,
    },
    Scroll {
        session_id: usize,
        action: WireScrollAction,
    },
    Reconnect {
        session_id: Option<usize>,
        #[serde(default)]
        force: bool,
    },
    ClosePane {
        session_id: usize,
    },
    /// Send Ctrl+L to every connected host, regardless of the broadcast scope.
    ClearScreen,
    ConnectHost {
        target: String,
    },
    LauncherQuery {
        query: String,
    },
    SearchQuery {
        query: String,
    },
    HostKeyReply {
        challenge_id: u64,
        decision: WireHostKeyDecision,
    },
    Ping {
        ts: u64,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct WireScrollbar {
    pub total: u64,
    pub offset: u64,
    pub len: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WireSessionMeta {
    pub id: usize,
    pub alias: String,
    pub hostname: String,
    pub port: u16,
    pub user: String,
    pub tags: Vec<String>,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disconnect_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub waiting_password: bool,
    pub diff_rows: usize,
    pub is_outlier: bool,
    pub is_targeted: bool,
    pub is_scrolled_back: bool,
    pub scrollbar: WireScrollbar,
}

#[derive(Debug, Clone, Serialize)]
pub struct WireCursor {
    pub x: u16,
    pub y: u16,
    pub visible: bool,
    pub style: &'static str,
    pub password_input: bool,
}

/// Compact cell run: `(text, fg_rgb_u32, bg_rgb_u32, style_flags_u8)`.
///
/// Style bitmask:
/// - `1`: bold
/// - `2`: italic
/// - `4`: faint
/// - `8`: underline
/// - `16`: strikethrough
/// - `32`: invisible
/// - `64`: wide (2-column glyph; each wide glyph is emitted as its own run)
pub type WireCellRun = (String, u32, u32, u8);

#[derive(Debug, Clone, Serialize)]
pub struct WirePaneSnapshot {
    pub session_id: usize,
    pub group_members: Vec<usize>,
    pub cols: u16,
    pub rows: u16,
    pub default_fg: u32,
    pub default_bg: u32,
    pub cursor: WireCursor,
    pub rows_runs: Vec<Vec<WireCellRun>>,
    pub row_diff_spans: Vec<Option<Vec<[usize; 2]>>>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct WireFilterCounts {
    pub outliers: usize,
    pub failed: usize,
    pub disconnected: usize,
    pub waiting: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct WireHostKeyChallenge {
    pub challenge_id: u64,
    pub host: String,
    pub port: u16,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WireLauncherItem {
    pub label: String,
    pub detail: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_ids: Option<Vec<usize>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WireSearchMatch {
    pub session_id: usize,
    pub host_alias: String,
    pub match_count: usize,
    pub sample_lines: Vec<(usize, String)>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMsg {
    Hello {
        fleet: String,
        room_id: String,
        remote_user: String,
        read_only: bool,
        is_local: bool,
        clients: usize,
    },
    Frame {
        seq: u64,
        view_mode: WireViewMode,
        focused: Option<usize>,
        zoomed: Option<usize>,
        scope: WireScope,
        show_diff: bool,
        normalize_diff: bool,
        current_page: usize,
        total_pages: usize,
        layout_cols: usize,
        layout_rows: usize,
        clients: usize,
        filter_counts: WireFilterCounts,
        sessions: Vec<WireSessionMeta>,
        panes: Vec<WirePaneSnapshot>,
        pending_host_keys: Vec<WireHostKeyChallenge>,
    },
    LauncherResults {
        query: String,
        items: Vec<WireLauncherItem>,
    },
    SearchResults {
        query: String,
        matches: Vec<WireSearchMatch>,
    },
    Toast {
        level: String,
        message: String,
    },
    Pong {
        ts: u64,
    },
    Error {
        message: String,
    },
}

#[inline]
pub fn rgb_to_u32(c: Rgb) -> u32 {
    ((c.r as u32) << 16) | ((c.g as u32) << 8) | (c.b as u32)
}

/// Encode a `fleet_vt::RenderSnapshot` into compact style runs for efficient WebSocket streaming.
pub fn encode_snapshot(
    session_id: usize,
    group_members: Vec<usize>,
    snap: &RenderSnapshot,
    row_diff_spans: Vec<Option<Vec<[usize; 2]>>>,
) -> WirePaneSnapshot {
    let default_fg = rgb_to_u32(snap.default_fg);
    let default_bg = rgb_to_u32(snap.default_bg);
    let mut rows_runs = Vec::with_capacity(snap.rows_data.len());

    for row in &snap.rows_data {
        let mut runs: Vec<WireCellRun> = Vec::new();
        for cell in &row.cells {
            if matches!(cell.width, CellWidth::SpacerTail | CellWidth::SpacerHead) {
                continue;
            }
            let fg = rgb_to_u32(cell.fg);
            let bg = rgb_to_u32(cell.bg);
            let mut flags = 0u8;
            if cell.bold {
                flags |= 1;
            }
            if cell.italic {
                flags |= 2;
            }
            if cell.faint {
                flags |= 4;
            }
            if cell.underline {
                flags |= 8;
            }
            if cell.strikethrough {
                flags |= 16;
            }
            if cell.invisible {
                flags |= 32;
            }
            let is_wide = cell.width == CellWidth::Wide;
            if is_wide {
                flags |= 64;
            }

            let ch = if cell.text.is_empty() {
                " "
            } else {
                cell.text.as_str()
            };

            if !is_wide
                && let Some(last) = runs.last_mut()
                && last.1 == fg
                && last.2 == bg
                && last.3 == flags
            {
                last.0.push_str(ch);
                continue;
            }

            runs.push((ch.to_string(), fg, bg, flags));
        }

        // Trim trailing default-background whitespace runs to save bandwidth.
        while let Some(last) = runs.last_mut() {
            if last.2 == default_bg && last.3 == 0 {
                let trimmed_len = last.0.trim_end_matches(' ').len();
                if trimmed_len == 0 {
                    runs.pop();
                    continue;
                }
                last.0.truncate(trimmed_len);
            }
            break;
        }

        rows_runs.push(runs);
    }

    let style = match snap.cursor.style {
        CursorStyle::Bar => "bar",
        CursorStyle::Block => "block",
        CursorStyle::Underline => "underline",
        CursorStyle::BlockHollow => "hollow",
    };

    WirePaneSnapshot {
        session_id,
        group_members,
        cols: snap.cols,
        rows: snap.rows,
        default_fg,
        default_bg,
        cursor: WireCursor {
            x: snap.cursor.x,
            y: snap.cursor.y,
            visible: snap.cursor.visible,
            style,
            password_input: snap.cursor.password_input,
        },
        rows_runs,
        row_diff_spans,
    }
}
