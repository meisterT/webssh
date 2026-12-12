# webssh

Browser-based multi-host SSH terminal wall (ClusterSSH replacement) designed to run alongside `wg-fleet` on a WireGuard fleet management/bastion host.

Reuses [`fleet-core`](https://github.com/meisterT/a440mux), [`fleet-vt`](https://github.com/meisterT/a440mux) (`libghostty-vt`), [`fleet-transport`](https://github.com/meisterT/a440mux) (`russh` / `LocalPtyTransport`), and [`fleet-inventory`](https://github.com/meisterT/a440mux) from `a440mux`.

## Architecture

```text
Browser (single-page HiDPI <canvas> UI, embedded via include_str!)
   ↕  single multiplexed WebSocket (WSS behind nginx)
Rust server (axum + tokio + fleet-core + fleet-vt + fleet-transport)
   ├─ Live inventory from wg-fleet (/run/wg_fleets.json, /run/wg_fleet_hosts, or HTTP API)
   ├─ Zero-TOFU SSH host verification via wg-fleet Host CA (/var/lib/wg-fleet/host_ca.pub)
   └─ Persistent FleetManager sessions over the management host's local SSH & WireGuard setup
```

- All SSH connections, `libghostty-vt` terminal state, fleet-wide viewport diffing, and Merge grouping stay **on the server**.
- Only **visible** panes (e.g., up to 4 cards in Merge view, the current page in Grid view, or 1 pane in Focus/Zoom view) are streamed to browsers, throttled (~40 fps default) and only emitted when `output_version()` or room state changes.
- Sessions persist across browser refreshes and reconnects; multiple admins can attach concurrently (with `?readonly=1` read-only observer mode).

## Quickstart (Local Demo Mode)

Requires `libghostty-vt` (see `a440mux` CI or set `LIBGHOSTTY_VT_LIB_DIR`).

```bash
# Run 6 local PTY shells without WireGuard or SSH
cargo run -- --local 6 --dev-no-auth --bind 127.0.0.1:8080
```

Open `http://127.0.0.1:8080/terminal/local` (or `/` for the fleet dashboard).

## Production Usage (`wg-fleet` Bastion)

`webssh` uses the bastion host's local SSH setup (`~/.ssh/config`, `SSH_AUTH_SOCK` / `ssh-agent`, `~/.ssh/id_ed25519` / `id_ecdsa` / `id_rsa`, plus optional `-i <key>` or `--fleet-keys-dir <dir>`):

```bash
webssh \
  --bind 127.0.0.1:8080 \
  --wg-fleets-json /run/wg_fleets.json \
  --wg-fleet-hosts /run/wg_fleet_hosts \
  --host-ca /var/lib/wg-fleet/host_ca.pub \
  --remote-user-header X-Remote-User \
  --audit-log /var/log/webssh/audit.jsonl
```

To serve under a sub-path (nginx `location ^~ /webssh/ { proxy_pass http://127.0.0.1:8080/; }`, which strips the prefix), add `--base-path /webssh` (`WEBSSH_BASE_PATH`) so the page builds its asset, API and WebSocket URLs under that prefix.

Optional HTTP inventory endpoint: `--wg-fleet-api http://127.0.0.1:9000` (polls `GET /api/fleets` and `GET /api/fleet/<name>/hosts`).

### Routes

- `/` — Fleet dashboard & active persistent sessions
- `/terminal/<fleet>` — Launch or reattach to an entire fleet
- `/terminal/<fleet>?hosts=h1,h2,...` — Launch or reattach to a host subset
- `/terminal/<fleet>?readonly=1` — Attach in read-only observer mode
- `/healthz` — Health check endpoint

## Keyboard Shortcuts

Browser-reserved shortcuts (`Ctrl+Shift+W/T/N/Q`) are intentionally avoided:

| Shortcut | Action |
|---|---|
| `Alt+1` / `Alt+2` / `Alt+3` | Switch view: Grid / Focus / Merge |
| `Alt+Arrows` | Move focus between panes |
| `Alt+Enter` | Toggle zoom on focused pane |
| `Alt+B` | Cycle broadcast scope (`Single` / `Subset` / `All`) |
| `Ctrl+Click` | Toggle pane or Merge group in `Subset` broadcast |
| `Alt+K` | Command palette (host search, `@tag`, glob, `connect <host>`, actions) |
| `Alt+F` | Scrollback search across all panes |
| `Alt+D` / `Alt+N` | Toggle inline diff / host+IP+timestamp normalization |
| `Alt+[` / `Alt+]` | Previous / Next Grid or Merge page |
| `Alt+R` | Reconnect disconnected target hosts |
| `Alt+T` | Toggle Tokyo Night (Dark) / Tokyo Day (Light) |
| `Alt+-` / `Alt+=` | Decrease / Increase terminal font size |
| `F1` | Shortcuts help modal |

## Deployment

See `deploy/nginx-webssh.conf` and `deploy/webssh.service` for a sample TLS-terminating nginx reverse proxy (with `auth_request` / mTLS `X-Remote-User` forwarding and WebSocket headers) and hardened `systemd` unit.
