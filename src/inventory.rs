//! `wg-fleet` live inventory discovery.
//!
//! Supports:
//! - Watching `/run/wg_fleets.json` and `/run/wg_fleet_hosts` (file or directory of per-fleet files)
//! - Polling an optional HTTP API (`GET /api/fleets` and `GET /api/fleet/<name>/hosts`)
//! - Resolving host SSH options (`User`, `Port`, `IdentityFile`, `ProxyJump`, `ProxyCommand`)
//!   through the local `~/.ssh/config` while preserving WireGuard IPs/hostnames
//! - Static `--hosts` and `--local N` demo mode (`LocalPtyTransport`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use fleet_inventory::{HostEntry, SshConfigInventory, demo_local_hosts};
use fleet_transport::SshConfig;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::config::ServerConfig;

#[derive(Debug, Clone, Serialize)]
pub struct HostSummary {
    pub alias: String,
    pub hostname: String,
    pub port: u16,
    pub user: String,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct FleetRecord {
    pub name: String,
    pub source: String,
    pub is_local: bool,
    pub hosts: Vec<HostEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FleetSummary {
    pub name: String,
    pub source: String,
    pub is_local: bool,
    pub host_count: usize,
    pub hosts: Vec<HostSummary>,
}

impl FleetRecord {
    pub fn summary(&self) -> FleetSummary {
        FleetSummary {
            name: self.name.clone(),
            source: self.source.clone(),
            is_local: self.is_local,
            host_count: self.hosts.len(),
            hosts: self
                .hosts
                .iter()
                .map(|h| HostSummary {
                    alias: h.alias.clone(),
                    hostname: h.hostname.clone(),
                    port: h.port,
                    user: h.user.clone(),
                    tags: h.tags.clone(),
                })
                .collect(),
        }
    }
}

#[derive(Clone)]
pub struct InventoryManager {
    config: Arc<ServerConfig>,
    ssh_config: Arc<SshConfig>,
    fleets: Arc<RwLock<BTreeMap<String, FleetRecord>>>,
    http: reqwest::Client,
}

impl InventoryManager {
    pub fn new(config: Arc<ServerConfig>) -> Self {
        let ssh_config = match &config.ssh_config {
            Some(path) => SshConfig::load_from_path(path).unwrap_or_default(),
            None => SshConfig::load_default(),
        };
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_default();
        Self {
            config,
            ssh_config: Arc::new(ssh_config),
            fleets: Arc::new(RwLock::new(BTreeMap::new())),
            http,
        }
    }

    pub fn ssh_config(&self) -> &SshConfig {
        &self.ssh_config
    }

    /// Perform an initial synchronous refresh from local files / CLI flags.
    pub async fn refresh_now(&self) {
        let mut discovered = self.scan_files_and_cli();

        if let Some(api_base) = &self.config.wg_fleet_api
            && let Ok(api_fleets) = self.fetch_api_fleets(api_base).await
        {
            for (name, rec) in api_fleets {
                discovered.insert(name, rec);
            }
        }

        let mut guard = self.fleets.write().await;
        *guard = discovered;
    }

    /// Spawn a background watcher that tracks mtimes of `/run/wg_fleets.json` and
    /// `/run/wg_fleet_hosts` (and polls `--wg-fleet-api` if configured).
    pub fn spawn_watcher(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let mut last_sig =
                file_tree_signature(&this.config.wg_fleets_json, &this.config.wg_fleet_hosts);
            let mut api_tick = 0u32;
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let sig =
                    file_tree_signature(&this.config.wg_fleets_json, &this.config.wg_fleet_hosts);
                api_tick = api_tick.wrapping_add(1);
                let poll_api = this.config.wg_fleet_api.is_some() && api_tick.is_multiple_of(5);
                if sig != last_sig || poll_api {
                    last_sig = sig;
                    this.refresh_now().await;
                }
            }
        })
    }

    pub async fn list_fleets(&self) -> Vec<FleetSummary> {
        let guard = self.fleets.read().await;
        // Alphabetical, with the synthetic `all` fleet last (shown on the right).
        let mut list: Vec<FleetSummary> = guard.values().map(FleetRecord::summary).collect();
        list.sort_by_key(|f| f.name == ALL_HOSTS_FLEET && f.source == "all fleets");
        list
    }

    pub async fn get_fleet(&self, fleet_name: &str) -> Option<FleetRecord> {
        if let Some(found) = self.fleets.read().await.get(fleet_name).cloned() {
            return Some(found);
        }
        // On-demand HTTP API lookup if configured (e.g. GET /api/fleet/<name>/hosts)
        if let Some(api_base) = &self.config.wg_fleet_api
            && let Ok(hosts) = self.fetch_api_fleet_hosts(api_base, fleet_name).await
            && !hosts.is_empty()
        {
            let rec = FleetRecord {
                name: fleet_name.to_string(),
                source: format!("api:{api_base}"),
                is_local: false,
                hosts,
            };
            self.fleets
                .write()
                .await
                .insert(fleet_name.to_string(), rec.clone());
            return Some(rec);
        }
        None
    }

    /// Resolve the host list for a fleet, optionally filtered to a requested subset (`?hosts=h1,h2`).
    /// For `--hosts` / unknown ad-hoc host aliases not in the discovered fleet, if `hosts_filter`
    /// is explicitly provided on a fleet named `ssh` or `adhoc`, resolves them via `~/.ssh/config`.
    pub async fn resolve_hosts(
        &self,
        fleet_name: &str,
        hosts_filter: Option<&[String]>,
    ) -> Option<(bool, Vec<HostEntry>)> {
        if let Some(fleet) = self.get_fleet(fleet_name).await {
            let selected = match hosts_filter {
                Some(filter) if !filter.is_empty() => {
                    let wanted: BTreeSet<String> = filter
                        .iter()
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect();
                    fleet
                        .hosts
                        .into_iter()
                        .filter(|h| {
                            wanted.contains(&h.alias.to_ascii_lowercase())
                                || wanted.contains(&h.hostname.to_ascii_lowercase())
                        })
                        .collect()
                }
                _ => fleet.hosts,
            };
            return Some((fleet.is_local, selected));
        }

        // Ad-hoc SSH fleet if user explicitly supplies ?hosts=... on /terminal/adhoc or /terminal/ssh
        if matches!(fleet_name, "ssh" | "adhoc")
            && let Some(filter) = hosts_filter
            && !filter.is_empty()
        {
            let inv = SshConfigInventory::from_config((*self.ssh_config).clone());
            let entries: Vec<HostEntry> = filter
                .iter()
                .map(|raw| {
                    let mut entry = inv.resolve_host(raw.trim());
                    self.apply_local_ssh_defaults(&mut entry, fleet_name);
                    entry
                })
                .collect();
            return Some((false, entries));
        }

        None
    }

    /// Resolve a single host string (used by command palette `connect <host>`).
    pub fn resolve_single_host(&self, raw: &str, fleet_name: &str) -> HostEntry {
        let inv = SshConfigInventory::from_config((*self.ssh_config).clone());
        let mut entry = inv.resolve_host(raw);
        self.apply_local_ssh_defaults(&mut entry, fleet_name);
        entry
    }

    fn scan_files_and_cli(&self) -> BTreeMap<String, FleetRecord> {
        let mut fleets: BTreeMap<String, FleetRecord> = BTreeMap::new();

        // 1. Local demo mode (--local N)
        if let Some(n) = self.config.local {
            fleets.insert(
                "local".to_string(),
                FleetRecord {
                    name: "local".to_string(),
                    source: format!("local-pty ({n})"),
                    is_local: true,
                    hosts: demo_local_hosts(n),
                },
            );
        }

        // 2. Static CLI --hosts
        if !self.config.hosts.is_empty() {
            let inv = SshConfigInventory::from_config((*self.ssh_config).clone());
            let entries = self
                .config
                .hosts
                .iter()
                .filter(|h| !h.trim().is_empty())
                .map(|raw| {
                    let mut entry = inv.resolve_host(raw.trim());
                    self.apply_local_ssh_defaults(&mut entry, "default");
                    entry
                })
                .collect();
            fleets.insert(
                "default".to_string(),
                FleetRecord {
                    name: "default".to_string(),
                    source: "cli".to_string(),
                    is_local: false,
                    hosts: entries,
                },
            );
        }

        // 3. Parse /run/wg_fleets.json
        let mut json_fleet_names: Vec<String> = Vec::new();
        if let Ok(raw_json) = fs::read_to_string(&self.config.wg_fleets_json)
            && let Ok(parsed) = parse_wg_fleets_json(&raw_json)
        {
            for (name, raw_hosts) in parsed {
                json_fleet_names.push(name.clone());
                let hosts = raw_hosts
                    .into_iter()
                    .map(|rh| self.materialize_host(rh, &name))
                    .collect();
                fleets.insert(
                    name.clone(),
                    FleetRecord {
                        name,
                        source: self.config.wg_fleets_json.display().to_string(),
                        is_local: false,
                        hosts,
                    },
                );
            }
        }

        // 4. Parse /run/wg_fleet_hosts (either a single /etc/hosts-style file or a directory)
        let hosts_path = &self.config.wg_fleet_hosts;
        if hosts_path.is_dir() {
            if let Ok(rd) = fs::read_dir(hosts_path) {
                for entry in rd.flatten() {
                    let path = entry.path();
                    if !path.is_file() {
                        continue;
                    }
                    let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if fname.starts_with('.') {
                        continue;
                    }
                    let fleet_name = fname
                        .strip_suffix(".hosts")
                        .or_else(|| fname.strip_suffix(".json"))
                        .unwrap_or(fname)
                        .to_string();
                    if let Ok(content) = fs::read_to_string(&path) {
                        let parsed = parse_hosts_file(&content, Some(&fleet_name));
                        let materialized: Vec<HostEntry> = parsed
                            .into_iter()
                            .map(|(_, rh)| self.materialize_host(rh, &fleet_name))
                            .collect();
                        merge_fleet_hosts(
                            &mut fleets,
                            fleet_name,
                            path.display().to_string(),
                            materialized,
                        );
                    }
                }
            }
        } else if hosts_path.is_file()
            && let Ok(content) = fs::read_to_string(hosts_path)
        {
            // A lone fleet is only the fallback: a name that matches a fleet (or an explicit
            // `# fleet:` comment) wins, so hosts of other fleets never land in it.
            let default_fleet = if json_fleet_names.len() == 1 {
                Some(json_fleet_names[0].clone())
            } else {
                None
            };
            let parsed = parse_hosts_file(&content, None);
            for (inferred_fleet, rh) in parsed {
                let fleet_name = inferred_fleet
                    .or_else(|| match_fleet_from_names(&rh.alias, &json_fleet_names))
                    .or_else(|| default_fleet.clone())
                    .unwrap_or_else(|| "wg-fleet".to_string());
                let host = self.materialize_host(rh, &fleet_name);
                merge_fleet_hosts(
                    &mut fleets,
                    fleet_name,
                    hosts_path.display().to_string(),
                    vec![host],
                );
            }
        }

        add_all_hosts_fleet(&mut fleets);
        fleets
    }

    async fn fetch_api_fleets(
        &self,
        api_base: &str,
    ) -> anyhow::Result<BTreeMap<String, FleetRecord>> {
        let base = api_base.trim_end_matches('/');
        let mut out = BTreeMap::new();
        let url = format!("{base}/api/fleets");
        let resp = self.http.get(&url).send().await?;
        if !resp.status().is_success() {
            return Ok(out);
        }
        let body = resp.text().await?;
        let parsed = parse_wg_fleets_json(&body)?;
        for (name, raw_hosts) in parsed {
            let hosts = if raw_hosts.is_empty() {
                self.fetch_api_fleet_hosts(base, &name)
                    .await
                    .unwrap_or_default()
            } else {
                raw_hosts
                    .into_iter()
                    .map(|rh| self.materialize_host(rh, &name))
                    .collect()
            };
            out.insert(
                name.clone(),
                FleetRecord {
                    name,
                    source: format!("api:{base}"),
                    is_local: false,
                    hosts,
                },
            );
        }
        Ok(out)
    }

    async fn fetch_api_fleet_hosts(
        &self,
        api_base: &str,
        fleet_name: &str,
    ) -> anyhow::Result<Vec<HostEntry>> {
        let base = api_base.trim_end_matches('/');
        let url = format!("{base}/api/fleet/{fleet_name}/hosts");
        let resp = self.http.get(&url).send().await?;
        if !resp.status().is_success() {
            return Ok(Vec::new());
        }
        let val: serde_json::Value = resp.json().await?;
        let raw_hosts = extract_raw_hosts_from_value(&val);
        Ok(raw_hosts
            .into_iter()
            .map(|rh| self.materialize_host(rh, fleet_name))
            .collect())
    }

    fn materialize_host(&self, raw: RawHost, fleet_name: &str) -> HostEntry {
        let resolved = self.ssh_config.resolve(&raw.alias);
        // Preserve discovered WireGuard IP/hostname if ~/.ssh/config didn't set a custom HostName.
        let hostname = if resolved.hostname != raw.alias {
            resolved.hostname
        } else if !raw.hostname.is_empty() {
            raw.hostname
        } else {
            raw.alias.clone()
        };

        let port = raw.port.unwrap_or(resolved.port);
        let user = raw
            .user
            .or_else(|| self.config.ssh_user.clone())
            .unwrap_or(resolved.user);

        let mut tags = raw.tags;
        if !tags.iter().any(|t| t == fleet_name) {
            tags.push(fleet_name.to_string());
        }

        let mut entry = HostEntry {
            alias: raw.alias,
            hostname,
            port,
            user,
            tags,
            identity_files: resolved.identity_files,
            proxy_jump: resolved.proxy_jump,
            proxy_command: resolved.proxy_command,
            user_known_hosts_file: resolved.user_known_hosts_file,
            keepalive_interval_secs: resolved.server_alive_interval,
        };
        self.apply_local_ssh_defaults(&mut entry, fleet_name);
        entry
    }

    fn apply_local_ssh_defaults(&self, entry: &mut HostEntry, fleet_name: &str) {
        // Prepend per-fleet key if --fleet-keys-dir has one
        if let Some(dir) = &self.config.fleet_keys_dir {
            let candidates = [
                dir.join(fleet_name),
                dir.join(format!("{fleet_name}.key")),
                dir.join(fleet_name).join("id_ed25519"),
                dir.join(fleet_name).join("id_rsa"),
            ];
            for cand in candidates {
                if cand.is_file() && !entry.identity_files.contains(&cand) {
                    entry.identity_files.insert(0, cand);
                }
            }
        }
        // Append CLI --identity files
        for id in &self.config.identity_files {
            if !entry.identity_files.contains(id) {
                entry.identity_files.push(id.clone());
            }
        }
        // Apply --ssh-user if user wasn't explicitly overridden
        if let Some(u) = &self.config.ssh_user
            && entry.user.is_empty()
        {
            entry.user = u.clone();
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct RawHost {
    alias: String,
    hostname: String,
    port: Option<u16>,
    user: Option<String>,
    tags: Vec<String>,
}

fn merge_fleet_hosts(
    fleets: &mut BTreeMap<String, FleetRecord>,
    fleet_name: String,
    source: String,
    new_hosts: Vec<HostEntry>,
) {
    let rec = fleets
        .entry(fleet_name.clone())
        .or_insert_with(|| FleetRecord {
            name: fleet_name,
            source,
            is_local: false,
            hosts: Vec::new(),
        });
    for h in new_hosts {
        if let Some(existing) = rec.hosts.iter_mut().find(|e| e.alias == h.alias) {
            if existing.hostname == existing.alias && h.hostname != h.alias {
                existing.hostname = h.hostname;
            }
            for tag in h.tags {
                if !existing.tags.contains(&tag) {
                    existing.tags.push(tag);
                }
            }
        } else {
            rec.hosts.push(h);
        }
    }
}

/// Name of the synthetic fleet holding every discovered (non-local) host across all fleets.
pub const ALL_HOSTS_FLEET: &str = "all";

/// Add the `all` fleet: every host of every discovered fleet, each keeping the SSH settings
/// (per-fleet key, user) of the fleet it came from. Skipped if a real fleet is named `all`.
fn add_all_hosts_fleet(fleets: &mut BTreeMap<String, FleetRecord>) {
    if fleets.contains_key(ALL_HOSTS_FLEET) {
        return;
    }
    let mut seen = BTreeSet::new();
    let hosts: Vec<HostEntry> = fleets
        .values()
        .filter(|f| !f.is_local)
        .flat_map(|f| f.hosts.iter())
        .filter(|h| seen.insert(h.alias.clone()))
        .cloned()
        .collect();
    if hosts.is_empty() {
        return;
    }
    fleets.insert(
        ALL_HOSTS_FLEET.to_string(),
        FleetRecord {
            name: ALL_HOSTS_FLEET.to_string(),
            source: "all fleets".to_string(),
            is_local: false,
            hosts,
        },
    );
}

fn match_fleet_from_names(alias: &str, fleet_names: &[String]) -> Option<String> {
    // wg-fleet names hosts `<host>.<fleet>.<domain>`: the fleet is the second label.
    if let Some(second) = alias.split('.').nth(1)
        && let Some(f) = fleet_names.iter().find(|f| f.as_str() == second)
    {
        return Some(f.clone());
    }
    for f in fleet_names {
        if alias.ends_with(&format!(".{f}")) || alias.starts_with(&format!("{f}-")) {
            return Some(f.clone());
        }
    }
    None
}

/// Parse `/run/wg_fleets.json` in any of the common JSON layouts:
/// - `{ "fleets": [ ... ] }`
/// - `[ "fleet-a", "fleet-b" ]` or `[ { "name": "fleet-a", "hosts": [...] } ]`
/// - `{ "fleet-a": { "hosts": [...] }, "fleet-b": { "peers": [...] } }`
fn parse_wg_fleets_json(raw: &str) -> anyhow::Result<Vec<(String, Vec<RawHost>)>> {
    let val: serde_json::Value = serde_json::from_str(raw)?;
    let mut out = Vec::new();

    if let Some(arr) = val.as_array() {
        parse_fleet_array(arr, &mut out);
        return Ok(out);
    }

    if let Some(obj) = val.as_object() {
        if let Some(arr) = obj.get("fleets").and_then(|v| v.as_array()) {
            parse_fleet_array(arr, &mut out);
            return Ok(out);
        }
        if let Some(map) = obj.get("fleets").and_then(|v| v.as_object()) {
            for (name, v) in map {
                out.push((name.clone(), extract_raw_hosts_from_value(v)));
            }
            return Ok(out);
        }
        for (name, v) in obj {
            out.push((name.clone(), extract_raw_hosts_from_value(v)));
        }
    }
    Ok(out)
}

fn parse_fleet_array(arr: &[serde_json::Value], out: &mut Vec<(String, Vec<RawHost>)>) {
    for item in arr {
        if let Some(name) = item.as_str() {
            if !name.trim().is_empty() {
                out.push((name.trim().to_string(), Vec::new()));
            }
        } else if let Some(obj) = item.as_object() {
            let name = obj
                .get("name")
                .or_else(|| obj.get("fleet"))
                .or_else(|| obj.get("id"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(name) = name {
                out.push((name.to_string(), extract_raw_hosts_from_value(item)));
            }
        }
    }
}

fn extract_raw_hosts_from_value(val: &serde_json::Value) -> Vec<RawHost> {
    if let Some(arr) = val.as_array() {
        return arr.iter().filter_map(parse_raw_host_json).collect();
    }
    let Some(obj) = val.as_object() else {
        return Vec::new();
    };
    let default_user = obj
        .get("user")
        .or_else(|| obj.get("ssh_user"))
        .and_then(|v| v.as_str())
        .map(String::from);
    let default_port = obj
        .get("port")
        .or_else(|| obj.get("ssh_port"))
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok());

    let list_val = obj
        .get("hosts")
        .or_else(|| obj.get("peers"))
        .or_else(|| obj.get("nodes"))
        .or_else(|| obj.get("machines"));

    let mut hosts = Vec::new();
    match list_val {
        Some(serde_json::Value::Array(arr)) => {
            for item in arr {
                if let Some(mut rh) = parse_raw_host_json(item) {
                    if rh.user.is_none() {
                        rh.user = default_user.clone();
                    }
                    if rh.port.is_none() {
                        rh.port = default_port;
                    }
                    hosts.push(rh);
                }
            }
        }
        Some(serde_json::Value::Object(map)) => {
            for (alias, item) in map {
                if let Some(mut rh) = parse_raw_host_json(item) {
                    if rh.alias.is_empty() {
                        rh.alias = alias.clone();
                    }
                    if rh.user.is_none() {
                        rh.user = default_user.clone();
                    }
                    if rh.port.is_none() {
                        rh.port = default_port;
                    }
                    hosts.push(rh);
                } else if let Some(ip) = item.as_str() {
                    hosts.push(RawHost {
                        alias: alias.clone(),
                        hostname: strip_cidr(ip),
                        port: default_port,
                        user: default_user.clone(),
                        tags: Vec::new(),
                    });
                }
            }
        }
        _ => {}
    }
    hosts
}

fn parse_raw_host_json(val: &serde_json::Value) -> Option<RawHost> {
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return None;
        }
        return Some(RawHost {
            alias: trimmed.to_string(),
            hostname: trimmed.to_string(),
            port: None,
            user: None,
            tags: Vec::new(),
        });
    }
    let obj = val.as_object()?;
    let hostname = obj
        .get("ip")
        .or_else(|| obj.get("wg_ip"))
        .or_else(|| obj.get("address"))
        .or_else(|| obj.get("hostname"))
        .or_else(|| obj.get("host"))
        .and_then(|v| v.as_str())
        .map(strip_cidr)
        .unwrap_or_default();
    let alias = obj
        .get("alias")
        .or_else(|| obj.get("name"))
        .or_else(|| obj.get("hostname"))
        .or_else(|| obj.get("host"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| hostname.clone());

    if alias.is_empty() && hostname.is_empty() {
        return None;
    }

    let port = obj
        .get("port")
        .or_else(|| obj.get("ssh_port"))
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok());
    let user = obj
        .get("user")
        .or_else(|| obj.get("ssh_user"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut tags = Vec::new();
    if let Some(arr) = obj.get("tags").and_then(|v| v.as_array()) {
        for t in arr {
            if let Some(ts) = t.as_str() {
                let t_trim = ts.trim();
                if !t_trim.is_empty() {
                    tags.push(t_trim.to_string());
                }
            }
        }
    }
    if let Some(role) = obj.get("role").and_then(|v| v.as_str())
        && !role.trim().is_empty()
    {
        tags.push(role.trim().to_string());
    }

    Some(RawHost {
        alias,
        hostname,
        port,
        user,
        tags,
    })
}

fn strip_cidr(ip: &str) -> String {
    ip.trim().split('/').next().unwrap_or(ip.trim()).to_string()
}

/// Parse an `/etc/hosts`-style file (e.g. `/run/wg_fleet_hosts`).
/// Supports optional inline metadata comments like `# fleet=prod tags=web,eu user=ops port=22`.
fn parse_hosts_file(content: &str, default_fleet: Option<&str>) -> Vec<(Option<String>, RawHost)> {
    let mut out = Vec::new();
    let mut current_section_fleet: Option<String> = default_fleet.map(String::from);

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Section header comments like `# fleet: prod` or `# [prod]`
        if let Some(comment) = trimmed.strip_prefix('#') {
            let c = comment.trim();
            if let Some(f) = c
                .strip_prefix("fleet:")
                .or_else(|| c.strip_prefix("fleet="))
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                current_section_fleet = Some(f.to_string());
            } else if c.starts_with('[') && c.ends_with(']') && c.len() > 2 {
                current_section_fleet = Some(c[1..c.len() - 1].trim().to_string());
            }
            continue;
        }

        let (body, comment) = match trimmed.split_once('#') {
            Some((b, c)) => (b.trim(), Some(c.trim())),
            None => (trimmed, None),
        };
        let parts: Vec<&str> = body.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }

        let (hostname, alias) = if parts.len() == 1 {
            (parts[0].to_string(), parts[0].to_string())
        } else {
            (strip_cidr(parts[0]), parts[1].to_string())
        };

        let mut fleet = current_section_fleet.clone();
        let mut user = None;
        let mut port = None;
        let mut tags = Vec::new();

        if let Some(c) = comment {
            for tok in c.split_whitespace() {
                if let Some(v) = tok.strip_prefix("fleet=") {
                    fleet = Some(v.to_string());
                } else if let Some(v) = tok.strip_prefix("user=") {
                    user = Some(v.to_string());
                } else if let Some(v) = tok.strip_prefix("port=") {
                    port = v.parse::<u16>().ok();
                } else if let Some(v) = tok.strip_prefix("tags=") {
                    for t in v.split(',') {
                        if !t.trim().is_empty() {
                            tags.push(t.trim().to_string());
                        }
                    }
                }
            }
        }

        out.push((
            fleet,
            RawHost {
                alias,
                hostname,
                port,
                user,
                tags,
            },
        ));
    }
    out
}

fn file_tree_signature(
    fleets_json: &Path,
    fleet_hosts: &Path,
) -> Vec<(PathBuf, Option<SystemTime>, u64)> {
    let mut sig = Vec::new();
    for path in [fleets_json, fleet_hosts] {
        if let Ok(meta) = fs::metadata(path) {
            sig.push((path.to_path_buf(), meta.modified().ok(), meta.len()));
            if meta.is_dir()
                && let Ok(rd) = fs::read_dir(path)
            {
                let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                children.sort();
                for child in children {
                    if let Ok(cm) = fs::metadata(&child) {
                        sig.push((child, cm.modified().ok(), cm.len()));
                    }
                }
            }
        }
    }
    sig
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wg_fleets_json_and_hosts_file() {
        let dir = tempfile::tempdir().unwrap();
        let fleets_json = dir.path().join("wg_fleets.json");
        let hosts_file = dir.path().join("wg_fleet_hosts");

        fs::write(
            &fleets_json,
            r#"{
                "prod": {
                    "ssh_user": "ops",
                    "peers": [
                        { "name": "web-01", "ip": "10.99.0.10/32", "tags": ["web"] },
                        { "name": "web-02", "ip": "10.99.0.11/32", "tags": ["web"] }
                    ]
                },
                "staging": {
                    "hosts": []
                }
            }"#,
        )
        .unwrap();

        fs::write(
            &hosts_file,
            "# fleet: staging\n\
             10.99.1.10 stg-01 stg-01.staging # tags=app,canary user=deploy\n\
             10.99.1.11 stg-02 # tags=app\n",
        )
        .unwrap();

        let mut cfg = ServerConfig::for_testing();
        cfg.wg_fleets_json = fleets_json;
        cfg.wg_fleet_hosts = hosts_file;

        let mgr = InventoryManager::new(Arc::new(cfg));
        let fleets = mgr.scan_files_and_cli();
        assert_eq!(fleets.len(), 3);
        assert_eq!(fleets.get("all").unwrap().hosts.len(), 4);

        let prod = fleets.get("prod").unwrap();
        assert_eq!(prod.hosts.len(), 2);
        assert_eq!(prod.hosts[0].alias, "web-01");
        assert_eq!(prod.hosts[0].hostname, "10.99.0.10");
        assert_eq!(prod.hosts[0].user, "ops");
        assert!(prod.hosts[0].tags.contains(&"web".to_string()));

        let stg = fleets.get("staging").unwrap();
        assert_eq!(stg.hosts.len(), 2);
        assert_eq!(stg.hosts[0].alias, "stg-01");
        assert_eq!(stg.hosts[0].hostname, "10.99.1.10");
        assert_eq!(stg.hosts[0].user, "deploy");
        assert!(stg.hosts[0].tags.contains(&"canary".to_string()));
    }

    #[test]
    fn assigns_wg_fleet_hosts_to_fleets_by_fqdn() {
        let dir = tempfile::tempdir().unwrap();
        let fleets_json = dir.path().join("wg_fleets.json");
        let hosts_file = dir.path().join("wg_fleet_hosts");

        // The layouts wg-fleet's hooks/fleets_file.py and hooks/hosts_file.py write
        fs::write(
            &fleets_json,
            r#"{
                "version": 1,
                "user_ca_keys": ["ssh-ed25519 AAAA ca"],
                "fleets": {
                    "northwest": { "static": false, "interface": "wg-nw", "port": 51820,
                                   "subnet": "fd00::/64", "ip6": "fd00::1", "node": "nw",
                                   "admin_principals": ["node:nw"] },
                    "southeast": { "static": true, "interface": "wg-se", "port": 51821,
                                   "subnet": "fd01::/64", "ip6": "fd01::1",
                                   "admin_principals": ["node:*"] }
                }
            }"#,
        )
        .unwrap();
        fs::write(
            &hosts_file,
            "fd00::1234 excavator.southeast.icpcnet.internal a12.southeast.icpcnet.internal\n\
             fd00::5678 driller.northwest.icpcnet.internal\n\
             fd00::9abc digger.southeast.icpcnet.internal\n\
             fd00::dead ghost.removed.icpcnet.internal\n",
        )
        .unwrap();

        let mut cfg = ServerConfig::for_testing();
        cfg.wg_fleets_json = fleets_json;
        cfg.wg_fleet_hosts = hosts_file;
        let fleets = InventoryManager::new(Arc::new(cfg)).scan_files_and_cli();

        let aliases = |name: &str| -> Vec<String> {
            fleets
                .get(name)
                .unwrap()
                .hosts
                .iter()
                .map(|h| h.alias.clone())
                .collect()
        };
        assert_eq!(
            aliases("southeast"),
            [
                "excavator.southeast.icpcnet.internal",
                "digger.southeast.icpcnet.internal"
            ]
        );
        assert_eq!(aliases("northwest"), ["driller.northwest.icpcnet.internal"]);
        // A fleet missing from wg_fleets.json (e.g. removed) is not merged into a served fleet
        assert_eq!(aliases("wg-fleet"), ["ghost.removed.icpcnet.internal"]);
        // `all` has every host once, across fleets
        assert_eq!(aliases("all").len(), 4);
        let se = &fleets.get("southeast").unwrap().hosts[0];
        assert_eq!(se.hostname, "fd00::1234");
        // wg_fleets.json's WireGuard listen port is not used as the SSH port
        assert_ne!(se.port, 51821);
    }

    #[test]
    fn single_fleet_is_only_a_fallback() {
        let names = vec!["only".to_string()];
        assert_eq!(
            match_fleet_from_names("h.only.example", &names).as_deref(),
            Some("only")
        );
        assert_eq!(match_fleet_from_names("h.other.example", &names), None);
    }
}
