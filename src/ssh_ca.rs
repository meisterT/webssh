//! OpenSSH `@cert-authority` host-key verification for `wg-fleet` and `known_hosts`.
//!
//! Works seamlessly with `fleet_transport::SshTransport` by implementing `HostKeyPrompt`:
//! - When `known_hosts` does not already contain a host key (`Unknown`), checks if any trusted
//!   Host CA (from `/var/lib/wg-fleet/host_ca.pub` or `@cert-authority` lines in `known_hosts`)
//!   applies to `(host, port)`.
//! - Performs a lightweight pure-Rust SSH KEX probe requesting `*-cert-v01@openssh.com` host
//!   certificates, cryptographically verifies the CA signature, `CertType::Host`, validity window,
//!   principals, and exact SHA-256 fingerprint binding to the `russh` KEX host key.
//! - If valid, returns `HostKeyDecision::TrustOnce` with zero TOFU prompts.
//! - Otherwise falls back to the interactive in-browser host-key prompt modal.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use fleet_transport::ssh_config::wildcard_match;
use fleet_transport::{HostKeyDecision, HostKeyPrompt};
use russh::keys::ssh_key::certificate::CertType;
use russh::keys::ssh_key::{Certificate, Fingerprint, HashAlg, PublicKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const SSH_MSG_KEXINIT: u8 = 20;
const SSH_MSG_KEX_ECDH_INIT: u8 = 30;
const SSH_MSG_KEX_ECDH_REPLY: u8 = 31;

/// A trusted SSH Host Certificate Authority entry.
#[derive(Debug, Clone)]
pub struct HostCaEntry {
    /// Host pattern CSV (e.g. `"*"` for `/var/lib/wg-fleet/host_ca.pub`, or pattern from `@cert-authority`).
    pub patterns: String,
    pub ca_key: PublicKey,
    pub fingerprint: Fingerprint,
}

/// Collection of trusted Host CAs loaded from `/var/lib/wg-fleet/host_ca.pub` and `known_hosts`.
#[derive(Debug, Clone, Default)]
pub struct HostCaStore {
    entries: Vec<HostCaEntry>,
}

impl HostCaStore {
    pub fn load(host_ca_path: Option<&Path>, known_hosts_path: Option<&Path>) -> Self {
        let mut entries = Vec::new();
        if let Some(p) = host_ca_path
            && let Ok(content) = fs::read_to_string(p)
        {
            entries.extend(parse_host_ca_file(&content));
        }
        if let Some(kh) = known_hosts_path
            && let Ok(content) = fs::read_to_string(kh)
        {
            entries.extend(parse_known_hosts_cert_authorities(&content));
        }
        Self { entries }
    }

    pub fn from_entries(entries: Vec<HostCaEntry>) -> Self {
        Self { entries }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Return SHA-256 fingerprints of all Host CAs whose pattern matches `(host, port)` or any alias.
    pub fn matching_ca_fingerprints(
        &self,
        host: &str,
        port: u16,
        aliases: &[String],
    ) -> Vec<Fingerprint> {
        let mut out = Vec::new();
        for entry in &self.entries {
            let matches_host = ca_patterns_match(&entry.patterns, host, port)
                || aliases
                    .iter()
                    .any(|a| ca_patterns_match(&entry.patterns, a, port));
            if matches_host && !out.contains(&entry.fingerprint) {
                out.push(entry.fingerprint);
            }
        }
        out
    }
}

/// Parse `/var/lib/wg-fleet/host_ca.pub` (supports plain OpenSSH public key lines as well as
/// `@cert-authority <patterns> <key>` lines).
pub fn parse_host_ca_file(content: &str) -> Vec<HostCaEntry> {
    let mut entries = Vec::new();
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(after) = trimmed.strip_prefix("@cert-authority")
            && after.starts_with(char::is_whitespace)
        {
            if let Some((patterns, key_str)) = split_first_ws(after.trim_start())
                && let Ok(ca_key) = PublicKey::from_openssh(key_str)
            {
                let fingerprint = ca_key.fingerprint(HashAlg::Sha256);
                entries.push(HostCaEntry {
                    patterns: patterns.to_string(),
                    ca_key,
                    fingerprint,
                });
            }
            continue;
        }
        if let Ok(ca_key) = PublicKey::from_openssh(trimmed) {
            let fingerprint = ca_key.fingerprint(HashAlg::Sha256);
            entries.push(HostCaEntry {
                patterns: "*".to_string(),
                ca_key,
                fingerprint,
            });
        }
    }
    entries
}

/// Parse `@cert-authority <patterns> <pubkey>` lines from an OpenSSH `known_hosts` file.
pub fn parse_known_hosts_cert_authorities(content: &str) -> Vec<HostCaEntry> {
    let mut entries = Vec::new();
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(after) = trimmed.strip_prefix("@cert-authority")
            && after.starts_with(char::is_whitespace)
            && let Some((patterns, key_str)) = split_first_ws(after.trim_start())
            && let Ok(ca_key) = PublicKey::from_openssh(key_str)
        {
            let fingerprint = ca_key.fingerprint(HashAlg::Sha256);
            entries.push(HostCaEntry {
                patterns: patterns.to_string(),
                ca_key,
                fingerprint,
            });
        }
    }
    entries
}

fn split_first_ws(s: &str) -> Option<(&str, &str)> {
    let idx = s.find(char::is_whitespace)?;
    let left = &s[..idx];
    let right = s[idx..].trim_start();
    (!left.is_empty() && !right.is_empty()).then_some((left, right))
}

fn ca_patterns_match(patterns_csv: &str, host: &str, port: u16) -> bool {
    let host_lower = host.to_ascii_lowercase();
    let bracketed = format!("[{host_lower}]:{port}");
    let mut matched = false;
    for raw_pat in patterns_csv.split(',') {
        let pat = raw_pat.trim().to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        let (negated, pat) = match pat.strip_prefix('!') {
            Some(p) => (true, p),
            None => (false, pat.as_str()),
        };
        let is_match = if pat == "*" {
            true
        } else {
            wildcard_match(pat, &host_lower) || wildcard_match(pat, &bracketed)
        };
        if is_match {
            if negated {
                return false;
            }
            matched = true;
        }
    }
    matched
}

/// Cryptographically validate an OpenSSH host certificate against trusted CAs, current time,
/// target host/aliases, and the exact SHA-256 fingerprint negotiated in the SSH session.
pub fn verify_host_certificate(
    cert: &Certificate,
    host: &str,
    aliases: &[String],
    expected_host_key_fingerprint: &str,
    ca_fingerprints: &[Fingerprint],
    now_unix: u64,
) -> Result<(), String> {
    if cert.cert_type() != CertType::Host {
        return Err("certificate is not a host certificate".to_string());
    }

    // Bind certificate's signed public key to the exact host key proved in KEX.
    let cert_pk_fp = cert.public_key().fingerprint(HashAlg::Sha256).to_string();
    if cert_pk_fp != expected_host_key_fingerprint {
        return Err(format!(
            "certificate public key ({cert_pk_fp}) does not match negotiated host key ({expected_host_key_fingerprint})"
        ));
    }

    // Cryptographic signature verification + CA trust check + validity window.
    cert.validate_at(now_unix, ca_fingerprints.iter())
        .map_err(|e| format!("host certificate validation failed: {e}"))?;

    // Principal check (empty valid_principals = wildcard per OpenSSH PROTOCOL.certkeys).
    let principals = cert.valid_principals();
    if !principals.is_empty() {
        let host_lower = host.to_ascii_lowercase();
        let ok = principals.iter().any(|p| {
            let p_low = p.to_ascii_lowercase();
            p_low == host_lower
                || wildcard_match(&p_low, &host_lower)
                || aliases.iter().any(|a| {
                    let a_low = a.to_ascii_lowercase();
                    p_low == a_low || wildcard_match(&p_low, &a_low)
                })
        });
        if !ok {
            return Err(format!(
                "host '{host}' is not in certificate valid_principals ({principals:?})"
            ));
        }
    }

    Ok(())
}

/// HostKeyPrompt wrapper that checks `@cert-authority` host certificates first (zero-TOFU for
/// `wg-fleet` enrolled machines) and falls back to an interactive browser prompt for unsigned hosts.
pub struct CertAwareHostKeyPrompt {
    ca_store: Arc<HostCaStore>,
    host_aliases: Arc<RwLock<HashMap<String, Vec<String>>>>,
    fallback: Arc<dyn HostKeyPrompt>,
}

impl CertAwareHostKeyPrompt {
    pub fn new(
        host_ca_path: Option<PathBuf>,
        known_hosts_path: Option<PathBuf>,
        host_aliases: Arc<RwLock<HashMap<String, Vec<String>>>>,
        fallback: Arc<dyn HostKeyPrompt>,
    ) -> Self {
        let ca_store = Arc::new(HostCaStore::load(
            host_ca_path.as_deref(),
            known_hosts_path.as_deref(),
        ));
        Self {
            ca_store,
            host_aliases,
            fallback,
        }
    }

    pub fn with_store(
        ca_store: Arc<HostCaStore>,
        host_aliases: Arc<RwLock<HashMap<String, Vec<String>>>>,
        fallback: Arc<dyn HostKeyPrompt>,
    ) -> Self {
        Self {
            ca_store,
            host_aliases,
            fallback,
        }
    }
}

#[async_trait]
impl HostKeyPrompt for CertAwareHostKeyPrompt {
    async fn confirm_unknown_host(
        &self,
        host: &str,
        port: u16,
        fingerprint: &str,
    ) -> HostKeyDecision {
        if !self.ca_store.is_empty() {
            let aliases = self
                .host_aliases
                .read()
                .ok()
                .and_then(|m| m.get(host).cloned())
                .unwrap_or_default();
            let ca_fps = self.ca_store.matching_ca_fingerprints(host, port, &aliases);
            if !ca_fps.is_empty()
                && let Ok(cert) = fetch_server_host_cert(host, port).await
            {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                match verify_host_certificate(&cert, host, &aliases, fingerprint, &ca_fps, now) {
                    Ok(()) => {
                        tracing::info!(
                            host,
                            port,
                            key_id = cert.key_id(),
                            "verified SSH host certificate via @cert-authority"
                        );
                        return HostKeyDecision::TrustOnce;
                    }
                    Err(reason) => {
                        tracing::warn!(
                            host,
                            port,
                            reason,
                            "host certificate present but failed CA verification; falling back to prompt"
                        );
                    }
                }
            }
        }

        self.fallback
            .confirm_unknown_host(host, port, fingerprint)
            .await
    }
}

/// Perform a minimal pure-Rust SSH-2.0 KEX probe to retrieve the remote server's OpenSSH
/// host certificate (`*-cert-v01@openssh.com`) without authenticating.
pub async fn fetch_server_host_cert(host: &str, port: u16) -> Result<Certificate, String> {
    let addr = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    tokio::time::timeout(PROBE_TIMEOUT, async move {
        let mut stream = TcpStream::connect(&addr)
            .await
            .map_err(|e| format!("cert probe tcp connect failed: {e}"))?;

        // 1. Exchange SSH-2.0 identification banners.
        stream
            .write_all(b"SSH-2.0-webssh_certprobe\r\n")
            .await
            .map_err(|e| format!("banner write failed: {e}"))?;
        read_ssh_banner(&mut stream).await?;

        // 2. Send SSH_MSG_KEXINIT advertising only OpenSSH host-certificate key algorithms.
        let kexinit = build_cert_kexinit_payload();
        write_ssh_packet(&mut stream, &kexinit).await?;

        // 3. Read server's SSH_MSG_KEXINIT.
        let srv_kex = read_ssh_packet(&mut stream).await?;
        if srv_kex.first().copied() != Some(SSH_MSG_KEXINIT) {
            return Err("server did not reply with SSH_MSG_KEXINIT".to_string());
        }

        // 4. Send SSH_MSG_KEX_ECDH_INIT with a dummy 32-byte X25519 ephemeral point
        //    (we only need the server's K_S host-certificate blob from KEX_ECDH_REPLY;
        //    the real session proof happens over russh's KEX).
        let mut ecdh_init = Vec::with_capacity(1 + 4 + 32);
        ecdh_init.push(SSH_MSG_KEX_ECDH_INIT);
        let dummy_ephemeral = [9u8; 32]; // valid Curve25519 basepoint-like non-zero bytes
        push_ssh_string(&mut ecdh_init, &dummy_ephemeral);
        write_ssh_packet(&mut stream, &ecdh_init).await?;

        // 5. Read SSH_MSG_KEX_ECDH_REPLY (skipping any SSH_MSG_EXT_INFO / IGNORE / DEBUG).
        for _ in 0..8 {
            let pkt = read_ssh_packet(&mut stream).await?;
            match pkt.first().copied() {
                Some(SSH_MSG_KEX_ECDH_REPLY) => {
                    let (ks_blob, _) = read_ssh_string(&pkt[1..])
                        .ok_or_else(|| "truncated K_S blob in KEX_ECDH_REPLY".to_string())?;
                    return Certificate::from_bytes(ks_blob)
                        .map_err(|e| format!("failed to parse OpenSSH host certificate: {e}"));
                }
                Some(2 | 4) => continue, // IGNORE / DEBUG
                Some(other) => {
                    return Err(format!("unexpected SSH packet {other} during cert probe"));
                }
                None => return Err("empty SSH packet".to_string()),
            }
        }
        Err("did not receive SSH_MSG_KEX_ECDH_REPLY".to_string())
    })
    .await
    .map_err(|_| "SSH host-certificate probe timed out".to_string())?
}

async fn read_ssh_banner(stream: &mut TcpStream) -> Result<String, String> {
    let mut line = Vec::with_capacity(128);
    let mut byte = [0u8; 1];
    for _ in 0..32 {
        line.clear();
        while line.len() < 512 {
            stream
                .read_exact(&mut byte)
                .await
                .map_err(|e| format!("banner read failed: {e}"))?;
            line.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
        }
        let s = String::from_utf8_lossy(&line);
        if s.starts_with("SSH-2.0-") {
            return Ok(s.trim().to_string());
        }
    }
    Err("missing SSH-2.0 banner".to_string())
}

fn push_ssh_string(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

fn read_ssh_string(input: &[u8]) -> Option<(&[u8], &[u8])> {
    if input.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([input[0], input[1], input[2], input[3]]) as usize;
    let rest = &input[4..];
    if rest.len() < len {
        return None;
    }
    Some((&rest[..len], &rest[len..]))
}

fn build_cert_kexinit_payload() -> Vec<u8> {
    let mut payload = Vec::with_capacity(512);
    payload.push(SSH_MSG_KEXINIT);
    payload.extend_from_slice(&[0x42u8; 16]); // cookie
    push_ssh_string(
        &mut payload,
        b"curve25519-sha256,curve25519-sha256@libssh.org",
    );
    push_ssh_string(
        &mut payload,
        b"ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp384-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com",
    );
    let ciphers = b"chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr";
    push_ssh_string(&mut payload, ciphers);
    push_ssh_string(&mut payload, ciphers);
    let macs = b"hmac-sha2-256-etm@openssh.com,hmac-sha2-256";
    push_ssh_string(&mut payload, macs);
    push_ssh_string(&mut payload, macs);
    push_ssh_string(&mut payload, b"none");
    push_ssh_string(&mut payload, b"none");
    push_ssh_string(&mut payload, b"");
    push_ssh_string(&mut payload, b"");
    payload.push(0); // first_kex_packet_follows = false
    payload.extend_from_slice(&0u32.to_be_bytes()); // reserved
    payload
}

async fn write_ssh_packet(stream: &mut TcpStream, payload: &[u8]) -> Result<(), String> {
    let block_size = 8usize;
    let unpadded = 4 + 1 + payload.len();
    let mut pad_len = block_size - (unpadded % block_size);
    if pad_len < 4 {
        pad_len += block_size;
    }
    let pkt_len = (1 + payload.len() + pad_len) as u32;
    let mut packet = Vec::with_capacity(4 + pkt_len as usize);
    packet.extend_from_slice(&pkt_len.to_be_bytes());
    packet.push(pad_len as u8);
    packet.extend_from_slice(payload);
    packet.resize(packet.len() + pad_len, 0);
    stream
        .write_all(&packet)
        .await
        .map_err(|e| format!("packet write failed: {e}"))
}

async fn read_ssh_packet(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("packet len read failed: {e}"))?;
    let pkt_len = u32::from_be_bytes(len_buf) as usize;
    if !(2..=65536).contains(&pkt_len) {
        return Err(format!("invalid SSH packet length {pkt_len}"));
    }
    let mut body = vec![0u8; pkt_len];
    stream
        .read_exact(&mut body)
        .await
        .map_err(|e| format!("packet body read failed: {e}"))?;
    let pad_len = body[0] as usize;
    if 1 + pad_len > body.len() {
        return Err("invalid SSH packet padding".to_string());
    }
    Ok(body[1..body.len() - pad_len].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::ssh_key::certificate::Builder as CertBuilder;
    use russh::keys::{Algorithm, PrivateKey};
    use tokio::net::TcpListener;

    fn gen_key() -> PrivateKey {
        PrivateKey::random(
            &mut russh::keys::ssh_key::rand_core::OsRng,
            Algorithm::Ed25519,
        )
        .unwrap()
    }

    fn sign_host_cert(
        ca_key: &PrivateKey,
        host_pub: &PublicKey,
        principals: &[&str],
        valid_after: u64,
        valid_before: u64,
    ) -> Certificate {
        let mut builder = CertBuilder::new_with_random_nonce(
            &mut russh::keys::ssh_key::rand_core::OsRng,
            host_pub.key_data().clone(),
            valid_after,
            valid_before,
        )
        .unwrap();
        builder.serial(1).unwrap();
        builder.key_id("wg-fleet-test-host").unwrap();
        builder.cert_type(CertType::Host).unwrap();
        for p in principals {
            builder.valid_principal(*p).unwrap();
        }
        builder.sign(ca_key).unwrap()
    }

    #[test]
    fn verifies_valid_host_cert_and_rejects_wrong_ca_principal_or_expired() {
        let ca = gen_key();
        let other_ca = gen_key();
        let host_key = gen_key();
        let wrong_host_key = gen_key();
        let now = 1_700_000_000u64;

        let cert = sign_host_cert(
            &ca,
            host_key.public_key(),
            &["web-01", "10.99.0.10"],
            now - 60,
            now + 3600,
        );
        let ca_fps = vec![ca.public_key().fingerprint(HashAlg::Sha256)];
        let expected_fp = host_key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string();

        // Valid host + matching alias
        assert!(
            verify_host_certificate(
                &cert,
                "10.99.0.10",
                &["web-01".to_string()],
                &expected_fp,
                &ca_fps,
                now
            )
            .is_ok()
        );

        // Wrong host key fingerprint (MITM binding check)
        let wrong_fp = wrong_host_key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string();
        assert!(
            verify_host_certificate(&cert, "10.99.0.10", &[], &wrong_fp, &ca_fps, now).is_err()
        );

        // Untrusted CA
        let other_fps = vec![other_ca.public_key().fingerprint(HashAlg::Sha256)];
        assert!(
            verify_host_certificate(&cert, "10.99.0.10", &[], &expected_fp, &other_fps, now)
                .is_err()
        );

        // Expired certificate
        assert!(
            verify_host_certificate(&cert, "10.99.0.10", &[], &expected_fp, &ca_fps, now + 7200)
                .is_err()
        );

        // Wrong principal
        assert!(
            verify_host_certificate(&cert, "10.99.0.99", &[], &expected_fp, &ca_fps, now).is_err()
        );
    }

    #[tokio::test]
    async fn probes_and_verifies_host_cert_over_tcp() {
        let ca = gen_key();
        let host_key = gen_key();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cert = sign_host_cert(
            &ca,
            host_key.public_key(),
            &["127.0.0.1", "wg-node-1"],
            now - 60,
            now + 3600,
        );
        let cert_bytes = cert.to_bytes().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await;
            let _ = read_ssh_banner(&mut sock).await;
            let _ = read_ssh_packet(&mut sock).await;
            let srv_kex = build_cert_kexinit_payload();
            let _ = write_ssh_packet(&mut sock, &srv_kex).await;
            let _ = read_ssh_packet(&mut sock).await; // KEX_ECDH_INIT
            let mut reply = Vec::new();
            reply.push(SSH_MSG_KEX_ECDH_REPLY);
            push_ssh_string(&mut reply, &cert_bytes);
            push_ssh_string(&mut reply, &[7u8; 32]);
            push_ssh_string(&mut reply, b"dummy-sig");
            let _ = write_ssh_packet(&mut sock, &reply).await;
        });

        let fetched = fetch_server_host_cert("127.0.0.1", addr.port())
            .await
            .unwrap();
        let ca_fps = vec![ca.public_key().fingerprint(HashAlg::Sha256)];
        let expected_fp = host_key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string();
        assert!(
            verify_host_certificate(
                &fetched,
                "127.0.0.1",
                &["wg-node-1".to_string()],
                &expected_fp,
                &ca_fps,
                now
            )
            .is_ok()
        );
    }
}
