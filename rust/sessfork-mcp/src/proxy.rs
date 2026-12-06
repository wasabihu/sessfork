//! Strong-typed proxy specification, secret redaction, and fail-closed reachability/preflight
//! guards for per-context isolated browser routing (zero external crates).

use std::fmt;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

const MAX_PROXY_URL_LEN: usize = 512;
const MAX_BYPASS_LIST_LEN: usize = 1024;
const MAX_PREFLIGHT_URL_LEN: usize = 512;
pub const DEFAULT_PROXY_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyScheme {
    Http,
    Https,
    Socks5,
    Socks5h,
    Socks4,
    Socks4a,
}

impl ProxyScheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Socks5 => "socks5",
            Self::Socks5h => "socks5h",
            Self::Socks4 => "socks4",
            Self::Socks4a => "socks4a",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw.to_ascii_lowercase().as_str() {
            "http" => Ok(Self::Http),
            "https" => Ok(Self::Https),
            "socks5" => Ok(Self::Socks5),
            "socks5h" => Ok(Self::Socks5h),
            "socks4" => Ok(Self::Socks4),
            "socks4a" => Ok(Self::Socks4a),
            other => Err(format!(
                "Unsupported proxy scheme '{}': expected http, https, socks5, socks5h, socks4, or socks4a",
                other
            )),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ProxyAuth {
    username: String,
    password: String,
}

impl ProxyAuth {
    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn password(&self) -> &str {
        &self.password
    }
}

impl fmt::Debug for ProxyAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProxyAuth(<REDACTED>)")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxySpec {
    scheme: ProxyScheme,
    host: String,
    port: u16,
    auth: Option<ProxyAuth>,
    bypass_list: Option<String>,
}

fn contains_forbidden_control_or_space(s: &str) -> bool {
    s.bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'<' | b'>' | b'"' | b'\'' | b'`'))
}

fn validate_proxy_host(host: &str) -> Result<String, String> {
    if host.is_empty() || host.len() > 253 {
        return Err("Proxy host must be between 1 and 253 characters".to_string());
    }
    if host.starts_with('[') || host.ends_with(']') {
        if !(host.starts_with('[') && host.ends_with(']')) {
            return Err("Malformed IPv6 bracket in proxy host".to_string());
        }
        let inner = &host[1..host.len() - 1];
        if inner.parse::<IpAddr>().is_err() {
            return Err("Invalid IPv6 address in proxy host".to_string());
        }
        return Ok(inner.to_ascii_lowercase());
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(host.to_ascii_lowercase());
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err("Invalid proxy hostname".to_string());
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("Invalid proxy hostname label".to_string());
        }
    }
    Ok(host.to_ascii_lowercase())
}

pub fn validate_proxy_bypass_list(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("proxyBypassList must not be empty when provided".to_string());
    }
    if trimmed.len() > MAX_BYPASS_LIST_LEN {
        return Err(format!(
            "proxyBypassList exceeds {} characters",
            MAX_BYPASS_LIST_LEN
        ));
    }
    if trimmed
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || matches!(b, b'\r' | b'\n' | b'"' | b'\'' | b'`' | b'\\'))
    {
        return Err("proxyBypassList contains forbidden characters".to_string());
    }
    let mut normalized = Vec::new();
    for part in trimmed.split(',') {
        let entry = part.trim();
        if entry.is_empty() {
            return Err("proxyBypassList contains an empty entry".to_string());
        }
        if entry.contains(char::is_whitespace) {
            return Err("proxyBypassList entries must not contain whitespace".to_string());
        }
        if !entry.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'.' | b'-' | b'_' | b':' | b'/' | b'*' | b'[' | b']')
        }) {
            return Err("proxyBypassList contains unsupported characters".to_string());
        }
        normalized.push(entry);
    }
    Ok(normalized.join(","))
}

impl ProxySpec {
    /// Parse a proxy URL (`scheme://[user:pass@]host:port`) upfront.
    /// Fails closed on unsupported schemes, whitespace/CRLF, paths, fragments, missing port, or
    /// malformed hosts. Error messages never echo proxy credentials.
    pub fn parse(raw: &str, bypass_list: Option<&str>) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("Proxy URL must not be empty".to_string());
        }
        if trimmed.len() > MAX_PROXY_URL_LEN {
            return Err(format!(
                "Proxy URL exceeds {} characters",
                MAX_PROXY_URL_LEN
            ));
        }
        if contains_forbidden_control_or_space(trimmed) {
            return Err("Proxy URL contains whitespace or control characters".to_string());
        }

        let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
            return Err(
                "Proxy URL must include a scheme (e.g. http://127.0.0.1:7890 or socks5h://127.0.0.1:1080)"
                    .to_string(),
            );
        };
        let scheme = ProxyScheme::parse(scheme_raw)?;

        if rest.contains('/') || rest.contains('?') || rest.contains('#') {
            return Err("Proxy URL must not contain a path, query, or fragment".to_string());
        }

        let (auth, host_port) = if let Some((userinfo, hp)) = rest.rsplit_once('@') {
            if userinfo.is_empty() {
                return Err("Proxy URL has empty userinfo before '@'".to_string());
            }
            if userinfo.contains('@') {
                return Err("Proxy URL contains multiple '@' separators".to_string());
            }
            let (user, pass) = match userinfo.split_once(':') {
                Some((u, p)) => (u, p),
                None => (userinfo, ""),
            };
            if user.is_empty() {
                return Err("Proxy URL username must not be empty".to_string());
            }
            (
                Some(ProxyAuth {
                    username: user.to_string(),
                    password: pass.to_string(),
                }),
                hp,
            )
        } else {
            (None, rest)
        };

        let (host_raw, port_raw) = if host_port.starts_with('[') {
            let Some(end_bracket) = host_port.find(']') else {
                return Err("Malformed IPv6 proxy address: missing ']'".to_string());
            };
            let bracketed = &host_port[..=end_bracket];
            let after = &host_port[end_bracket + 1..];
            let Some(p_str) = after.strip_prefix(':') else {
                return Err("Proxy URL requires an explicit :port".to_string());
            };
            (bracketed, p_str)
        } else {
            let Some((h, p)) = host_port.rsplit_once(':') else {
                return Err("Proxy URL requires an explicit :port".to_string());
            };
            if h.contains(':') {
                return Err("IPv6 proxy host must be enclosed in brackets ([::1]:1080)".to_string());
            }
            (h, p)
        };

        let host = validate_proxy_host(host_raw)?;
        let port = port_raw
            .parse::<u16>()
            .map_err(|_| "Proxy URL port must be an integer in 1..=65535".to_string())?;
        if port == 0 {
            return Err("Proxy URL port must be non-zero (1..=65535)".to_string());
        }

        let clean_bypass = match bypass_list {
            Some(b) if !b.trim().is_empty() => Some(validate_proxy_bypass_list(b)?),
            _ => None,
        };

        Ok(Self {
            scheme,
            host,
            port,
            auth,
            bypass_list: clean_bypass,
        })
    }

    #[cfg(test)]
    pub fn scheme(&self) -> ProxyScheme {
        self.scheme
    }

    #[cfg(test)]
    pub fn host(&self) -> &str {
        &self.host
    }

    #[cfg(test)]
    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn has_auth(&self) -> bool {
        self.auth.is_some()
    }

    pub fn bypass_list(&self) -> Option<&str> {
        self.bypass_list.as_deref()
    }

    fn formatted_host_port(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Always-safe display string with credentials stripped (`scheme://host:port`).
    pub fn redacted_url(&self) -> String {
        format!("{}://{}", self.scheme.as_str(), self.formatted_host_port())
    }

    /// Internal CDP `Target.createBrowserContext({ proxyServer })` value sent only over
    /// private CDP transport (never OS process argv, never printed to logs or LLM context).
    pub(crate) fn cdp_proxy_server_internal(&self) -> String {
        match &self.auth {
            Some(auth) if !auth.password().is_empty() => format!(
                "{}://{}:{}@{}",
                self.scheme.as_str(),
                auth.username(),
                auth.password(),
                self.formatted_host_port()
            ),
            Some(auth) => format!(
                "{}://{}@{}",
                self.scheme.as_str(),
                auth.username(),
                self.formatted_host_port()
            ),
            None => self.redacted_url(),
        }
    }

    /// Scrub any raw proxy credentials from downstream engine error strings before returning
    /// them to MCP callers, HTTP clients, or stderr.
    pub fn redact_secrets_in_text(&self, text: &str) -> String {
        let Some(auth) = &self.auth else {
            return text.to_string();
        };
        let mut out = text.to_string();
        let full_internal = self.cdp_proxy_server_internal();
        out = out.replace(&full_internal, &self.redacted_url());
        if !auth.password().is_empty() {
            let pair = format!("{}:{}", auth.username(), auth.password());
            out = out.replace(&pair, "<REDACTED>");
            out = out.replace(auth.password(), "<REDACTED>");
        }
        out
    }

    /// Verify the proxy TCP endpoint is accepting connections before creating a browser context.
    /// Fails closed on DNS failure, connection refused, or timeout without exposing credentials.
    pub fn probe_tcp_reachability(&self, timeout: Duration) -> Result<Duration, String> {
        let start = Instant::now();
        let addrs: Vec<SocketAddr> = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|e| {
                format!(
                    "PROXY_UNREACHABLE: failed to resolve proxy {}: {}",
                    self.redacted_url(),
                    e
                )
            })?
            .collect();
        if addrs.is_empty() {
            return Err(format!(
                "PROXY_UNREACHABLE: proxy {} resolved to no socket addresses",
                self.redacted_url()
            ));
        }

        let mut last_err = String::new();
        for addr in addrs.iter().take(4) {
            match TcpStream::connect_timeout(addr, timeout) {
                Ok(_stream) => return Ok(start.elapsed()),
                Err(e) => {
                    last_err = e.to_string();
                }
            }
        }
        Err(format!(
            "PROXY_UNREACHABLE: could not connect to proxy {} within {}ms ({})",
            self.redacted_url(),
            timeout.as_millis(),
            last_err
        ))
    }
}

/// Validate an optional user-configured preflight URL (`http://` or `https://` only, no userinfo).
pub fn validate_preflight_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PREFLIGHT_URL_LEN {
        return Err("preflightUrl must be a non-empty http(s):// URL".to_string());
    }
    if contains_forbidden_control_or_space(trimmed) {
        return Err("preflightUrl contains whitespace or control characters".to_string());
    }
    let rest = if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else {
        return Err("preflightUrl must start with http:// or https://".to_string());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(
            "preflightUrl must have a valid host and must not contain userinfo".to_string(),
        );
    }
    Ok(trimmed.to_string())
}

/// Validate an ISO-3166 alpha-2 country code (e.g. `US`, `JP`, `DE`).
pub fn validate_country_code(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() != 2 || !trimmed.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(format!(
            "Invalid expectedCountry '{}': expected 2-letter ISO-3166 country code (e.g. US, JP, DE)",
            trimmed
        ));
    }
    Ok(trimmed.to_ascii_uppercase())
}

/// Extract a 2-letter ISO-3166 country code from either:
/// - Cloudflare trace format (`loc=US\n...`)
/// - JSON object (`{"country":"US"}`, `{"country_code":"US"}`, `{"countryCode":"US"}`)
pub fn extract_country_from_preflight_body(body: &str) -> Option<String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            for key in ["country", "country_code", "countryCode", "loc"] {
                if let Some(code) = val.get(key).and_then(|v| v.as_str()) {
                    if let Ok(valid) = validate_country_code(code) {
                        return Some(valid);
                    }
                }
            }
        }
    }
    for line in trimmed.lines() {
        let l = line.trim();
        for prefix in ["loc=", "country=", "country_code="] {
            if let Some(rest) = l.strip_prefix(prefix) {
                if let Ok(valid) = validate_country_code(rest) {
                    return Some(valid);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn parses_supported_schemes_and_redacts_credentials() {
        let p = ProxySpec::parse(
            "socks5h://alice:s3cr3t_pw@proxy.example.com:1080",
            Some("localhost, 127.0.0.1, *.internal"),
        )
        .expect("valid socks5h proxy");
        assert_eq!(p.scheme(), ProxyScheme::Socks5h);
        assert_eq!(p.host(), "proxy.example.com");
        assert_eq!(p.port(), 1080);
        assert!(p.has_auth());
        assert_eq!(p.redacted_url(), "socks5h://proxy.example.com:1080");
        assert_eq!(p.bypass_list(), Some("localhost,127.0.0.1,*.internal"));

        // Neither Debug nor redacted_url nor scrub output may leak the password.
        let dbg_str = format!("{:?}", p);
        assert!(!dbg_str.contains("s3cr3t_pw"));
        assert!(!p.redacted_url().contains("s3cr3t_pw"));
        let scrubbed = p.redact_secrets_in_text(&format!(
            "failed via {} (alice:s3cr3t_pw)",
            p.cdp_proxy_server_internal()
        ));
        assert!(!scrubbed.contains("s3cr3t_pw"));
        assert!(scrubbed.contains("socks5h://proxy.example.com:1080"));

        let v6 = ProxySpec::parse("http://[::1]:7890", None).expect("ipv6 proxy");
        assert_eq!(v6.redacted_url(), "http://[::1]:7890");
    }

    #[test]
    fn rejects_invalid_proxy_urls_and_bypass_lists_fail_closed() {
        for bad in [
            "",
            "127.0.0.1:7890",
            "ftp://127.0.0.1:21",
            "file:///etc/passwd",
            "javascript://127.0.0.1:80",
            "http://127.0.0.1:0",
            "http://127.0.0.1",
            "http://127.0.0.1:8080/path",
            "http://127.0.0.1:8080#frag",
            "http://127.0.0.1:8080\r\nX-Inject: 1",
            "http://bad host:8080",
            "http://:pass@127.0.0.1:8080",
            "http://a@b@127.0.0.1:8080",
            "http://[::1:8080",
        ] {
            assert!(
                ProxySpec::parse(bad, None).is_err(),
                "expected invalid proxy URL to fail: {:?}",
                bad
            );
        }

        for bad_bypass in ["", "localhost, ", "a b", "localhost\n127.0.0.1", "a;rm -rf"] {
            assert!(
                validate_proxy_bypass_list(bad_bypass).is_err(),
                "expected invalid bypass list to fail: {:?}",
                bad_bypass
            );
        }
    }

    #[test]
    fn tcp_reachability_probe_distinguishes_live_and_dead_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind live port");
        let live_port = listener.local_addr().expect("local addr").port();
        let live = ProxySpec::parse(&format!("http://127.0.0.1:{}", live_port), None)
            .expect("valid live proxy");
        assert!(live.probe_tcp_reachability(Duration::from_secs(2)).is_ok());

        // Bind-and-drop to obtain an unused port for negative control.
        let dead_port = {
            let tmp = TcpListener::bind("127.0.0.1:0").expect("bind dead port");
            tmp.local_addr().expect("dead addr").port()
        };
        let dead = ProxySpec::parse(
            &format!("http://user:TOP_SECRET_PW@127.0.0.1:{}", dead_port),
            None,
        )
        .expect("valid dead proxy");
        let err = dead
            .probe_tcp_reachability(Duration::from_secs(2))
            .expect_err("dead proxy must fail closed");
        assert!(err.starts_with("PROXY_UNREACHABLE:"));
        assert!(!err.contains("TOP_SECRET_PW"));
        assert!(err.contains(&format!("http://127.0.0.1:{}", dead_port)));
    }

    #[test]
    fn extracts_country_from_cloudflare_trace_and_json() {
        let cf = "fl=123\nh=cloudflare.com\nip=1.2.3.4\nloc=us\ntls=TLSv1.3\n";
        assert_eq!(
            extract_country_from_preflight_body(cf).as_deref(),
            Some("US")
        );
        let js = r#"{"ip":"1.2.3.4","country_code":"jp"}"#;
        assert_eq!(
            extract_country_from_preflight_body(js).as_deref(),
            Some("JP")
        );
        assert_eq!(
            extract_country_from_preflight_body("<html>error</html>"),
            None
        );
    }
}
