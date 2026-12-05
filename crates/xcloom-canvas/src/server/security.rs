//! Session token, DNS-rebinding Host validation, and CSRF origin/fetch-metadata guards.

use super::http_util::{json_error, ApiError};
use super::state::{CanvasServerState, SESSION_TOKEN_HEADER};
use axum::extract::{Request as AxumRequest, State};
use axum::http::{header, Method, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use axum::Json;
use serde_json::json;
use xcloom_core::constant_time_eq;

/// Require the per-launch session token on state-changing requests (and on every request when
/// the server listens beyond loopback).
pub(super) async fn session_token_guard(
    State(state): State<CanvasServerState>,
    req: AxumRequest,
    next: Next,
) -> std::result::Result<Response, ApiError> {
    let mutating = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if mutating || state.reads_require_token() {
        let from_header = req
            .headers()
            .get(SESSION_TOKEN_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .map(str::to_string)
            .or_else(|| {
                req.headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.trim().strip_prefix("Bearer "))
                    .map(|t| t.trim().to_string())
            });
        let from_query = req.uri().query().and_then(|q| {
            q.split('&')
                .find_map(|kv| kv.strip_prefix("token="))
                .map(str::to_string)
        });
        let ok = from_header
            .or(from_query)
            .is_some_and(|t| constant_time_eq(t.as_bytes(), state.session_token.as_bytes()));
        if !ok {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "ok": false,
                    "error": "missing or invalid session token: open the URL printed by `xcloom canvas serve` (it carries ?token=...)",
                    "token_required": true,
                })),
            ));
        }
    }
    Ok(next.run(req).await)
}

pub(super) fn parse_authority_host_port(
    authority: &str,
    default_port: u16,
) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
    {
        return None;
    }

    if let Some(rest) = trimmed.strip_prefix('[') {
        let close = rest.find(']')?;
        let ipv6_str = &rest[..close];
        let ipv6: std::net::Ipv6Addr = ipv6_str.parse().ok()?;
        let tail = &rest[close + 1..];
        let port = if tail.is_empty() {
            default_port
        } else {
            let port_str = tail.strip_prefix(':')?;
            if port_str.is_empty() {
                return None;
            }
            port_str.parse::<u16>().ok()?
        };
        return Some((ipv6.to_string(), port));
    }

    let (host_part, port) = match trimmed.split_once(':') {
        Some((h, port_str)) => {
            if port_str.is_empty() || port_str.contains(':') {
                return None;
            }
            let p = port_str.parse::<u16>().ok()?;
            (h, p)
        }
        None => (trimmed, default_port),
    };

    if host_part.is_empty() {
        return None;
    }
    Some((host_part.to_ascii_lowercase(), port))
}

pub(super) fn parse_authority_host(authority: &str) -> Option<String> {
    parse_authority_host_port(authority, 80).map(|(h, _)| h)
}

pub(super) fn is_localhost_or_v4_loopback(host: &str) -> bool {
    host == "localhost" || host == "127.0.0.1"
}

pub(super) fn is_allowed_request_host(host: &str) -> bool {
    host == "localhost" || host.parse::<std::net::IpAddr>().is_ok()
}

pub(super) fn parse_origin_host_port(origin_header: &str) -> Option<(String, u16)> {
    let trimmed = origin_header.trim();
    if trimmed.eq_ignore_ascii_case("null") {
        return None;
    }
    if let Some(authority) = trimmed.strip_prefix("http://") {
        parse_authority_host_port(authority, 80)
    } else if let Some(authority) = trimmed.strip_prefix("https://") {
        parse_authority_host_port(authority, 443)
    } else {
        None
    }
}

pub(super) fn origin_matches_request_host_port(
    origin_host: &str,
    origin_port: u16,
    req_host: &str,
    req_port: u16,
) -> bool {
    if origin_port != req_port {
        return false;
    }
    if origin_host == req_host {
        return true;
    }
    is_localhost_or_v4_loopback(origin_host) && is_localhost_or_v4_loopback(req_host)
}

pub(super) async fn host_rebind_guard(
    req: AxumRequest,
    next: Next,
) -> std::result::Result<Response, ApiError> {
    if let Some(raw_host) = req.headers().get(header::HOST) {
        let host_str = raw_host
            .to_str()
            .map_err(|_| json_error(StatusCode::FORBIDDEN, "invalid Host header"))?;
        let host = parse_authority_host(host_str)
            .ok_or_else(|| json_error(StatusCode::FORBIDDEN, "malformed Host header"))?;
        if !is_allowed_request_host(&host) {
            return Err(json_error(
                StatusCode::FORBIDDEN,
                format!("DNS rebinding guard blocked non-local Host '{host}'"),
            ));
        }
    }
    Ok(next.run(req).await)
}

pub(super) async fn csrf_and_rebind_guard(
    req: AxumRequest,
    next: Next,
) -> std::result::Result<Response, ApiError> {
    let mut validated_req_host_port: Option<(String, u16)> = None;
    if let Some(raw_host) = req.headers().get(header::HOST) {
        let host_str = raw_host
            .to_str()
            .map_err(|_| json_error(StatusCode::FORBIDDEN, "invalid Host header"))?;
        let (host, port) = parse_authority_host_port(host_str, 80)
            .ok_or_else(|| json_error(StatusCode::FORBIDDEN, "malformed Host header"))?;
        if !is_allowed_request_host(&host) {
            return Err(json_error(
                StatusCode::FORBIDDEN,
                format!("DNS rebinding guard blocked non-local Host '{host}'"),
            ));
        }
        validated_req_host_port = Some((host, port));
    }

    if let Some(sec_site) = req.headers().get("sec-fetch-site") {
        let allowed_site = sec_site
            .to_str()
            .map(|s| {
                let t = s.trim();
                t.eq_ignore_ascii_case("same-origin") || t.eq_ignore_ascii_case("none")
            })
            .unwrap_or(false);
        if !allowed_site {
            return Err(json_error(
                StatusCode::FORBIDDEN,
                "non-same-origin browser request blocked by CSRF guard",
            ));
        }
    }

    let is_state_mutating = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if let Some(raw_origin) = req.headers().get(header::ORIGIN) {
        let origin_str = raw_origin
            .to_str()
            .map_err(|_| json_error(StatusCode::FORBIDDEN, "invalid Origin header"))?;
        let (origin_host, origin_port) = parse_origin_host_port(origin_str).ok_or_else(|| {
            json_error(
                StatusCode::FORBIDDEN,
                "cross-origin request blocked by CSRF guard",
            )
        })?;

        match validated_req_host_port.as_ref() {
            Some((req_host, req_port)) => {
                if !origin_matches_request_host_port(&origin_host, origin_port, req_host, *req_port)
                {
                    return Err(json_error(
                        StatusCode::FORBIDDEN,
                        format!(
                            "cross-origin request from '{origin_host}:{origin_port}' to '{req_host}:{req_port}' blocked by CSRF guard"
                        ),
                    ));
                }
            }
            None if is_state_mutating => {
                return Err(json_error(
                    StatusCode::FORBIDDEN,
                    "Origin header on state-mutating request requires matching Host header",
                ));
            }
            None => {
                if !is_localhost_or_v4_loopback(&origin_host)
                    && !origin_host
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
                {
                    return Err(json_error(
                        StatusCode::FORBIDDEN,
                        format!("cross-origin request from '{origin_host}' blocked by CSRF guard"),
                    ));
                }
            }
        }
    }

    Ok(next.run(req).await)
}
