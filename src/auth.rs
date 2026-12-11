//! Upstream reverse-proxy authentication (`X-Remote-User`) and WebSocket `Origin` validation.

use axum::http::{HeaderMap, StatusCode};

use crate::config::ServerConfig;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedUser {
    pub username: String,
}

/// Extract the authenticated admin username from the configured upstream header
/// (e.g. `X-Remote-User` injected by nginx `auth_request` / OIDC / client TLS cert).
pub fn extract_user(
    headers: &HeaderMap,
    config: &ServerConfig,
) -> Result<AuthenticatedUser, StatusCode> {
    if let Some(raw) = headers.get(config.remote_user_header.as_str()) {
        let Ok(s) = raw.to_str() else {
            return Err(StatusCode::UNAUTHORIZED);
        };
        let trimmed = s.trim();
        if trimmed.is_empty()
            || trimmed.len() > 128
            || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(StatusCode::UNAUTHORIZED);
        }
        return Ok(AuthenticatedUser {
            username: trimmed.to_string(),
        });
    }

    if config.dev_no_auth {
        return Ok(AuthenticatedUser {
            username: "dev".to_string(),
        });
    }

    Err(StatusCode::UNAUTHORIZED)
}

/// Normalize an authority (`host[:port]`) for scheme-aware comparison, stripping default ports.
fn normalize_authority(scheme: Option<&str>, authority: &str) -> String {
    let lower = authority.trim().to_ascii_lowercase();
    match scheme {
        Some("http") => lower.strip_suffix(":80").unwrap_or(&lower).to_string(),
        Some("https") => lower.strip_suffix(":443").unwrap_or(&lower).to_string(),
        _ => lower,
    }
}

/// Parse an `Origin` header (`http(s)://host[:port]`) into `(scheme, normalized_authority)`.
fn parse_origin(origin: &str) -> Option<(&str, String)> {
    let trimmed = origin.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else {
        let r = trimmed.strip_prefix("http://")?;
        ("http", r)
    };
    // Origin must not contain path, query, fragment, or userinfo.
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
    {
        return None;
    }
    Some((scheme, normalize_authority(Some(scheme), rest)))
}

/// Validate the WebSocket `Origin` header against `--allowed-origin` entries and the request
/// `Host` / `X-Forwarded-Host` header to prevent Cross-Site WebSocket Hijacking (CSWSH).
pub fn validate_ws_origin(headers: &HeaderMap, config: &ServerConfig) -> Result<(), String> {
    let Some(origin_val) = headers.get("origin") else {
        return Err("missing Origin header".to_string());
    };
    let Ok(origin_str) = origin_val.to_str() else {
        return Err("invalid non-UTF8 Origin header".to_string());
    };
    let Some((scheme, origin_auth)) = parse_origin(origin_str) else {
        return Err(format!("malformed Origin header '{origin_str}'"));
    };

    // 1. Explicit allow-list match
    for allowed in &config.allowed_origins {
        let allowed_trim = allowed.trim();
        if allowed_trim.eq_ignore_ascii_case(origin_str.trim()) {
            return Ok(());
        }
        if let Some((a_scheme, a_auth)) = parse_origin(allowed_trim)
            && a_scheme == scheme
            && a_auth == origin_auth
        {
            return Ok(());
        }
    }

    // 2. Match against X-Forwarded-Host (when behind nginx) or Host header
    let mut candidate_hosts: Vec<&str> = Vec::new();
    if let Some(xfh) = headers
        .get("x-forwarded-host")
        .and_then(|v| v.to_str().ok())
        && let Some(first) = xfh.split(',').next()
    {
        candidate_hosts.push(first.trim());
    }
    if let Some(host) = headers.get("host").and_then(|v| v.to_str().ok()) {
        candidate_hosts.push(host.trim());
    }

    for cand in candidate_hosts {
        if cand.is_empty() {
            continue;
        }
        let cand_norm = normalize_authority(Some(scheme), cand);
        if cand_norm == origin_auth {
            return Ok(());
        }
    }

    Err(format!(
        "Origin '{origin_str}' does not match Host or allowed origins"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn extract_user_requires_header_unless_dev_no_auth() {
        let mut cfg = ServerConfig::for_testing();
        let mut headers = HeaderMap::new();
        assert_eq!(extract_user(&headers, &cfg), Err(StatusCode::UNAUTHORIZED));

        headers.insert("X-Remote-User", HeaderValue::from_static("alice"));
        assert_eq!(extract_user(&headers, &cfg).unwrap().username, "alice");

        headers.insert("X-Remote-User", HeaderValue::from_static("bad user"));
        assert_eq!(extract_user(&headers, &cfg), Err(StatusCode::UNAUTHORIZED));

        cfg.dev_no_auth = true;
        headers.clear();
        assert_eq!(extract_user(&headers, &cfg).unwrap().username, "dev");
    }

    #[test]
    fn origin_validation_blocks_cross_site_and_allows_same_host_or_allowlist() {
        let mut cfg = ServerConfig::for_testing();
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("mgmt.example.com"));

        // Missing Origin rejected
        assert!(validate_ws_origin(&headers, &cfg).is_err());

        // Matching HTTPS Origin behind nginx accepted
        headers.insert(
            "origin",
            HeaderValue::from_static("https://mgmt.example.com"),
        );
        assert!(validate_ws_origin(&headers, &cfg).is_ok());

        // Matching Origin with explicit default port accepted
        headers.insert(
            "origin",
            HeaderValue::from_static("https://mgmt.example.com:443"),
        );
        assert!(validate_ws_origin(&headers, &cfg).is_ok());

        // Cross-site Origin rejected
        headers.insert(
            "origin",
            HeaderValue::from_static("https://evil.example.net"),
        );
        assert!(validate_ws_origin(&headers, &cfg).is_err());

        // Explicitly allowed origin accepted
        cfg.allowed_origins
            .push("https://ops.internal:8443".to_string());
        headers.insert(
            "origin",
            HeaderValue::from_static("https://ops.internal:8443"),
        );
        assert!(validate_ws_origin(&headers, &cfg).is_ok());
    }
}
