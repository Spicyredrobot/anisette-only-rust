//! Minimal HTTP/1.1 client over raw `std::net::TcpStream::connect` + `rustls`.
//!
//! Designed for environments like iSH (32-bit `x86` Linux emulator) where
//! `setsockopt` timeout calls (`SO_RCVTIMEO` / `SO_SNDTIMEO`) or `ureq`'s
//! connection pool return `EINVAL` (`os error 22`).
//!
//! Deliberately performs zero `setsockopt`, `set_read_timeout`,
//! `set_write_timeout`, `set_nodelay`, or `connect_timeout` calls, and sends
//! `Connection: close` on every request.

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

use rustls_pki_types::ServerName;

/// Install the target-appropriate rustls CryptoProvider once per process.
/// Uses pure-Rust `rustls-rustcrypto` on 32-bit `x86` Linux (no `ring`, no SSE2)
/// and `ring` on all other targets.
pub fn install_default_provider() {
    #[cfg(all(target_arch = "x86", target_os = "linux"))]
    {
        let _ = rustls_rustcrypto::provider().install_default();
    }
    #[cfg(not(all(target_arch = "x86", target_os = "linux")))]
    {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
}

/// Parsed response from a raw HTTPS request.
#[derive(Debug, Clone)]
pub struct RawResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RawResponse {
    /// Case-insensitive header lookup.
    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&lower))
            .map(|(_, v)| v.as_str())
    }

    /// Decode body as UTF-8 string.
    pub fn text(&self) -> Result<String, String> {
        String::from_utf8(self.body.clone())
            .map_err(|e| format!("Invalid UTF-8 response body: {}", e))
    }
}

/// Parse an `https://host[:port]/path` URL into `(host, port, target)`.
pub fn parse_https_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("Refusing non-HTTPS URL: {}", url))?;
    let (authority, target) = match rest.find('/') {
        Some(idx) => {
            let (a, p) = rest.split_at(idx);
            let t = if p.is_empty() { "/" } else { p };
            (a, t.to_string())
        }
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return Err(format!("Missing host in URL: {}", url));
    }
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let end = after_bracket
            .find(']')
            .ok_or_else(|| format!("Malformed IPv6 host in URL: {}", url))?;
        let host = &after_bracket[..end];
        let tail = &after_bracket[end + 1..];
        let port = if tail.is_empty() {
            443u16
        } else if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| format!("Invalid port in URL: {}", url))?
        } else {
            return Err(format!("Malformed authority in URL: {}", url));
        };
        (host.to_string(), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .map_err(|_| format!("Invalid port in URL: {}", url))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 443u16)
    };
    Ok((host, port, target))
}

/// Resolve a `Location` header against the current `https://` URL.
pub fn resolve_redirect_url(current_url: &str, location: &str) -> Result<String, String> {
    let loc = location.trim();
    if loc.starts_with("https://") {
        return Ok(loc.to_string());
    }
    if loc.starts_with("http://") {
        return Err(format!("Refusing HTTPS to HTTP downgrade redirect: {}", loc));
    }
    let (host, port, _) = parse_https_url(current_url)?;
    let port_part = if port == 443 {
        String::new()
    } else {
        format!(":{}", port)
    };
    let host_part = if host.contains(':') {
        format!("[{}]", host)
    } else {
        host
    };
    if loc.starts_with('/') {
        Ok(format!("https://{}{}{}", host_part, port_part, loc))
    } else {
        let base_dir = current_url
            .rfind('/')
            .map(|i| &current_url[..=i])
            .unwrap_or(current_url);
        Ok(format!("{}{}", base_dir, loc))
    }
}

/// Decode HTTP/1.1 `Transfer-Encoding: chunked` payload.
pub fn decode_chunked(mut input: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let crlf = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "Malformed chunked response: missing chunk size CRLF".to_string())?;
        let size_line = std::str::from_utf8(&input[..crlf])
            .map_err(|_| "Malformed chunked response: non-UTF-8 chunk size".to_string())?;
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex, 16)
            .map_err(|_| format!("Malformed chunked response: invalid chunk size '{}'", hex))?;
        input = &input[crlf + 2..];
        if chunk_len == 0 {
            break;
        }
        if input.len() < chunk_len {
            return Err("Malformed chunked response: truncated chunk payload".to_string());
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(format!("Response body exceeded {} byte limit", max_bytes));
        }
        out.extend_from_slice(&input[..chunk_len]);
        input = &input[chunk_len..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        } else {
            return Err("Malformed chunked response: missing trailing CRLF".to_string());
        }
    }
    Ok(out)
}

/// Parse a raw HTTP/1.1 response buffer.
pub fn parse_http_response(raw: &[u8], max_body_bytes: usize) -> Result<RawResponse, String> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "Malformed HTTP response: missing header terminator".to_string())?;
    let head = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| "Malformed HTTP response: non-UTF-8 headers".to_string())?;
    let body_raw = &raw[header_end + 4..];

    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "Malformed HTTP response: empty status line".to_string())?;
    let mut parts = status_line.split_whitespace();
    let _http_ver = parts
        .next()
        .ok_or_else(|| format!("Malformed HTTP status line: {}", status_line))?;
    let status: u16 = parts
        .next()
        .ok_or_else(|| format!("Malformed HTTP status line: {}", status_line))?
        .parse()
        .map_err(|_| format!("Invalid HTTP status code in: {}", status_line))?;

    let mut headers = Vec::new();
    let mut is_chunked = false;
    let mut content_len: Option<usize> = None;

    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if key.eq_ignore_ascii_case("content-length") {
                if let Ok(n) = val.parse::<usize>() {
                    content_len = Some(n);
                }
            }
            headers.push((key, val));
        }
    }

    let body = if is_chunked {
        decode_chunked(body_raw, max_body_bytes)?
    } else if let Some(n) = content_len {
        let take_n = n.min(max_body_bytes);
        if body_raw.len() < take_n {
            return Err(format!(
                "Truncated HTTP response body: got {} bytes, expected {}",
                body_raw.len(),
                take_n
            ));
        }
        body_raw[..take_n].to_vec()
    } else {
        if body_raw.len() > max_body_bytes {
            return Err(format!(
                "Response body exceeded {} byte limit",
                max_body_bytes
            ));
        }
        body_raw.to_vec()
    };

    Ok(RawResponse {
        status,
        headers,
        body,
    })
}

fn raw_https_once(
    tls_cfg: Arc<rustls::ClientConfig>,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    max_body_bytes: usize,
) -> Result<RawResponse, String> {
    let (host, port, target) = parse_https_url(url)?;
    let server_name = ServerName::try_from(host.clone())
        .map_err(|e| format!("Invalid DNS host '{}': {}", host, e))?;

    // Plain blocking connect with zero setsockopt / timeout / nodelay calls.
    let mut tcp = TcpStream::connect((host.as_str(), port))
        .map_err(|e| format!("TCP connect failed for {}:{} ({})", host, port, e))?;

    let mut conn = rustls::ClientConnection::new(tls_cfg, server_name)
        .map_err(|e| format!("rustls ClientConnection error for {}: {}", host, e))?;
    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);

    let host_header = if port == 443 {
        if host.contains(':') {
            format!("[{}]", host)
        } else {
            host.clone()
        }
    } else if host.contains(':') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    };

    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        method, target, host_header
    );
    for (k, v) in headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");

    tls.write_all(req.as_bytes())
        .map_err(|e| format!("TLS write request failed for {}: {}", url, e))?;
    if let Some(b) = body {
        tls.write_all(b)
            .map_err(|e| format!("TLS write body failed for {}: {}", url, e))?;
    }
    tls.flush()
        .map_err(|e| format!("TLS flush failed for {}: {}", url, e))?;

    let max_total = max_body_bytes.saturating_add(65_536);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len().saturating_add(n) > max_total {
                    return Err(format!("Response exceeded {} byte limit", max_total));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(ref e) if e.kind() == ErrorKind::UnexpectedEof => {
                // Some servers close TCP without TLS close_notify.
                break;
            }
            Err(e) => {
                return Err(format!("TLS read failed for {}: {}", url, e));
            }
        }
    }

    parse_http_response(&buf, max_body_bytes)
}

/// Perform an HTTPS request using raw `TcpStream::connect` + `rustls`,
/// following up to `max_redirects` redirects without calling `setsockopt`.
pub fn https_request(
    tls_cfg: Arc<rustls::ClientConfig>,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    max_redirects: u32,
    max_body_bytes: usize,
) -> Result<RawResponse, String> {
    let mut current_url = url.to_string();
    let mut current_method = method.to_string();
    let mut current_body = body;
    let mut remaining = max_redirects;

    loop {
        let resp = raw_https_once(
            tls_cfg.clone(),
            &current_method,
            &current_url,
            headers,
            current_body,
            max_body_bytes,
        )?;
        let is_redirect = matches!(resp.status, 301 | 302 | 303 | 307 | 308);
        if is_redirect && remaining > 0 {
            if let Some(loc) = resp.header("location") {
                current_url = resolve_redirect_url(&current_url, loc)?;
                if resp.status == 303 {
                    current_method = "GET".to_string();
                    current_body = None;
                }
                remaining -= 1;
                continue;
            }
        }
        return Ok(resp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_https_urls() {
        let (h, p, t) =
            parse_https_url("https://gsa.apple.com/grandslam/GsService2/lookup").unwrap();
        assert_eq!(h, "gsa.apple.com");
        assert_eq!(p, 443);
        assert_eq!(t, "/grandslam/GsService2/lookup");

        let (h2, p2, t2) = parse_https_url("https://example.com:8443/a/b?c=1").unwrap();
        assert_eq!(h2, "example.com");
        assert_eq!(p2, 8443);
        assert_eq!(t2, "/a/b?c=1");

        assert!(parse_https_url("http://example.com/").is_err());
    }

    #[test]
    fn resolves_redirects_safely() {
        assert_eq!(
            resolve_redirect_url(
                "https://web.archive.org/web/123id_/https://example.com/a",
                "/web/456id_/https://example.com/a"
            )
            .unwrap(),
            "https://web.archive.org/web/456id_/https://example.com/a"
        );
        assert!(resolve_redirect_url("https://example.com/a", "http://example.com/b").is_err());
    }

    #[test]
    fn parses_content_length_response() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Test: yes\r\n\r\nhello";
        let resp = parse_http_response(raw, 1024).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.header("x-test"), Some("yes"));
        assert_eq!(resp.text().unwrap(), "hello");
    }

    #[test]
    fn decodes_chunked_response() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let resp = parse_http_response(raw, 1024).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.text().unwrap(), "hello world");
    }
}
