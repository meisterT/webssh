use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Parser;

#[derive(Debug, Clone, Parser)]
#[command(
    name = "webssh",
    version,
    about = "Browser-based multi-host SSH terminal wall (ClusterSSH replacement) for wg-fleet"
)]
pub struct ServerConfig {
    /// Address and port to bind the HTTP/WebSocket server to (defaults to loopback for nginx).
    #[arg(long, env = "WEBSSH_BIND", default_value = "127.0.0.1:8080")]
    pub bind: SocketAddr,

    /// Local demo mode: spawn N local PTY shells instead of SSH (no WireGuard/SSH required).
    #[arg(long, env = "WEBSSH_LOCAL")]
    pub local: Option<usize>,

    /// Optional comma-separated static hosts (resolved via ~/.ssh/config) exposed as the 'default' fleet.
    #[arg(long, value_delimiter = ',')]
    pub hosts: Vec<String>,

    /// Path to wg-fleet active fleets JSON file.
    #[arg(
        long,
        env = "WEBSSH_WG_FLEETS_JSON",
        default_value = "/run/wg_fleets.json"
    )]
    pub wg_fleets_json: PathBuf,

    /// Path to wg-fleet hosts file or directory of per-fleet host files.
    #[arg(
        long,
        env = "WEBSSH_WG_FLEET_HOSTS",
        default_value = "/run/wg_fleet_hosts"
    )]
    pub wg_fleet_hosts: PathBuf,

    /// Optional wg-fleet HTTP API base URL (e.g. http://127.0.0.1:9000) for polling GET /api/fleet/<name>/hosts.
    #[arg(long, env = "WEBSSH_WG_FLEET_API")]
    pub wg_fleet_api: Option<String>,

    /// Path to wg-fleet SSH host CA public key for zero-TOFU @cert-authority host verification.
    #[arg(
        long,
        env = "WEBSSH_HOST_CA",
        default_value = "/var/lib/wg-fleet/host_ca.pub"
    )]
    pub host_ca: PathBuf,

    /// Optional path to OpenSSH known_hosts file (defaults to ~/.ssh/known_hosts).
    #[arg(long, env = "WEBSSH_KNOWN_HOSTS")]
    pub known_hosts: Option<PathBuf>,

    /// Optional path to OpenSSH client config file (defaults to ~/.ssh/config).
    #[arg(long, env = "WEBSSH_SSH_CONFIG")]
    pub ssh_config: Option<PathBuf>,

    /// Default SSH username for wg-fleet hosts when not specified by inventory or ~/.ssh/config.
    #[arg(long, env = "WEBSSH_SSH_USER")]
    pub ssh_user: Option<String>,

    /// Extra SSH private key files to offer (in addition to ssh-agent and ~/.ssh/config / ~/.ssh/id_*).
    #[arg(short = 'i', long = "identity")]
    pub identity_files: Vec<PathBuf>,

    /// Optional directory containing per-fleet SSH private keys (<dir>/<fleet> or <dir>/<fleet>/id_ed25519).
    #[arg(long, env = "WEBSSH_FLEET_KEYS_DIR")]
    pub fleet_keys_dir: Option<PathBuf>,

    /// Disable ssh-agent (SSH_AUTH_SOCK) authentication.
    #[arg(long, env = "WEBSSH_NO_SSH_AGENT")]
    pub no_ssh_agent: bool,

    /// HTTP header forwarded by upstream reverse proxy containing the authenticated username.
    #[arg(
        long,
        env = "WEBSSH_REMOTE_USER_HEADER",
        default_value = "X-Remote-User"
    )]
    pub remote_user_header: String,

    /// URL path prefix when served under a sub-path by a reverse proxy that strips it
    /// (e.g. `/webssh` for `location /webssh/ { proxy_pass http://127.0.0.1:8080/; }`).
    #[arg(long, env = "WEBSSH_BASE_PATH", default_value = "", value_parser = parse_base_path)]
    pub base_path: String,

    /// Disable upstream auth header check for local development (authenticates as 'dev').
    #[arg(long, env = "WEBSSH_DEV_NO_AUTH")]
    pub dev_no_auth: bool,

    /// Additional allowed WebSocket Origin values (e.g. https://ops.example.com).
    /// Same-host Origins matching the request Host header are always allowed.
    #[arg(
        long = "allowed-origin",
        env = "WEBSSH_ALLOWED_ORIGINS",
        value_delimiter = ','
    )]
    pub allowed_origins: Vec<String>,

    /// Maximum number of concurrent persistent fleet rooms.
    #[arg(long, env = "WEBSSH_MAX_SESSIONS", default_value_t = 32)]
    pub max_sessions: usize,

    /// Maximum number of concurrent browser clients attached to a single fleet room.
    #[arg(long, env = "WEBSSH_MAX_CLIENTS_PER_SESSION", default_value_t = 16)]
    pub max_clients_per_session: usize,

    /// Idle timeout in seconds before reaping a fleet room with zero connected browsers.
    #[arg(long, env = "WEBSSH_SESSION_IDLE_TIMEOUT", default_value_t = 1800)]
    pub session_idle_timeout_secs: u64,

    /// Maximum scrollback buffer size (bytes) per libghostty-vt terminal instance.
    #[arg(long, env = "WEBSSH_MAX_SCROLLBACK", default_value_t = 2_000_000)]
    pub max_scrollback: usize,

    /// Maximum server-to-browser frame rate (frames per second, 10..=60).
    #[arg(long, env = "WEBSSH_FPS", default_value_t = 40)]
    pub fps: u32,

    /// Optional JSONL audit log file path (never logs keystrokes or passwords).
    #[arg(long, env = "WEBSSH_AUDIT_LOG")]
    pub audit_log: Option<PathBuf>,
}

impl ServerConfig {
    /// Clamped frame interval in milliseconds for throttled terminal streaming.
    pub fn frame_interval_ms(&self) -> u64 {
        let fps = self.fps.clamp(10, 60);
        (1000 / fps as u64).max(16)
    }

    /// Build a sensible test/dev config with custom overrides.
    pub fn for_testing() -> Self {
        Self {
            bind: "127.0.0.1:0".parse().unwrap(),
            local: None,
            hosts: Vec::new(),
            wg_fleets_json: PathBuf::from("/nonexistent/wg_fleets.json"),
            wg_fleet_hosts: PathBuf::from("/nonexistent/wg_fleet_hosts"),
            wg_fleet_api: None,
            host_ca: PathBuf::from("/nonexistent/host_ca.pub"),
            known_hosts: None,
            ssh_config: None,
            ssh_user: None,
            identity_files: Vec::new(),
            fleet_keys_dir: None,
            no_ssh_agent: true,
            remote_user_header: "X-Remote-User".to_string(),
            base_path: String::new(),
            dev_no_auth: false,
            allowed_origins: Vec::new(),
            max_sessions: 16,
            max_clients_per_session: 8,
            session_idle_timeout_secs: 300,
            max_scrollback: 200_000,
            fps: 40,
            audit_log: None,
        }
    }
}

/// Normalize `--base-path` to `""` or `/seg[/seg...]` (no trailing slash). Only URL-safe,
/// HTML-safe characters are accepted because the value is embedded into the served page.
pub fn parse_base_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let with_slash = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    let valid = with_slash[1..].split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && seg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~'))
    });
    if !valid {
        return Err(format!(
            "invalid base path '{raw}': use segments of [A-Za-z0-9._~-], e.g. /webssh"
        ));
    }
    Ok(with_slash)
}

#[cfg(test)]
mod base_path_tests {
    use super::parse_base_path;

    #[test]
    fn normalizes_and_validates() {
        assert_eq!(parse_base_path("").unwrap(), "");
        assert_eq!(parse_base_path("/").unwrap(), "");
        assert_eq!(parse_base_path("webssh").unwrap(), "/webssh");
        assert_eq!(parse_base_path("/webssh/").unwrap(), "/webssh");
        assert_eq!(parse_base_path("/ops/webssh").unwrap(), "/ops/webssh");
        assert!(parse_base_path("/we\"bssh").is_err());
        assert!(parse_base_path("/a//b").is_err());
        assert!(parse_base_path("/../x").is_err());
        assert!(parse_base_path("/a b").is_err());
    }
}
