//! Parsing, selective subscription sync, and sing-box configuration generation
//! for VLESS, Hysteria2, and Trojan proxy nodes.

use std::collections::{HashMap, HashSet};

use base64::Engine as _;
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde_json::{Map, Value, json};
use thiserror::Error;
use url::Url;

use crate::{ProxyConfig, ProxyNodeOptions, ProxySubscription, SecretString, uuid};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProxyNodeError {
    #[error("proxy link is empty")]
    EmptyInput,
    #[error("unsupported proxy link scheme '{0}'")]
    UnsupportedScheme(String),
    #[error("invalid proxy link: {0}")]
    InvalidUri(String),
    #[error("subscription contains no supported VLESS, Hysteria2, or Trojan nodes")]
    NoSupportedNodes,
    #[error("invalid proxy node configuration: {0}")]
    InvalidConfig(String),
}

#[derive(Clone, PartialEq, Eq)]
pub struct ParsedProxyNode {
    pub source_key: String,
    pub name: String,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<SecretString>,
    pub node_options: Option<ProxyNodeOptions>,
}

impl std::fmt::Debug for ParsedProxyNode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ParsedProxyNode")
            .field("source_key", &self.source_key)
            .field("name", &self.name)
            .field("protocol", &self.protocol)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("node_options", &self.node_options)
            .finish()
    }
}

impl ParsedProxyNode {
    pub fn into_proxy_config(
        self,
        group_id: Option<String>,
        subscription_id: Option<String>,
    ) -> ProxyConfig {
        let subscription_node_key = subscription_id.as_ref().map(|_| self.source_key);
        let subscription_custom_name = subscription_id.as_ref().map(|_| false);
        ProxyConfig {
            id: uuid(),
            name: self.name,
            protocol: self.protocol,
            host: self.host,
            port: self.port,
            command: None,
            username: self.username,
            password: self.password,
            password_id: None,
            group_id,
            node_options: self.node_options,
            subscription_id,
            subscription_node_key,
            subscription_custom_name,
        }
    }

    pub fn summary_badge(&self) -> String {
        match self.protocol.as_str() {
            "vless" => match self
                .node_options
                .as_ref()
                .and_then(|opts| opts.security.as_deref())
            {
                Some("reality") => "VLESS · Reality".to_string(),
                Some("tls") => "VLESS · TLS".to_string(),
                _ => "VLESS".to_string(),
            },
            "hysteria2" => {
                if self
                    .node_options
                    .as_ref()
                    .and_then(|opts| opts.obfs_type.as_deref())
                    .is_some_and(|v| !v.is_empty())
                {
                    "Hysteria2 · Obfs".to_string()
                } else {
                    "Hysteria2".to_string()
                }
            }
            "trojan" => match self
                .node_options
                .as_ref()
                .and_then(|opts| opts.security.as_deref())
            {
                Some("reality") => "Trojan · Reality".to_string(),
                Some("none") => "Trojan".to_string(),
                _ => "Trojan · TLS".to_string(),
            },
            "socks5" => "SOCKS5".to_string(),
            "http" => "HTTP".to_string(),
            other => other.to_uppercase(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSubscription {
    pub nodes: Vec<ParsedProxyNode>,
    pub skipped_unsupported: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionSelectionOutcome {
    pub proxies: Vec<ProxyConfig>,
    pub added_count: usize,
    pub updated_count: usize,
    pub removed_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionSyncOutcome {
    pub proxies: Vec<ProxyConfig>,
    pub updated_count: usize,
    pub unchanged_count: usize,
    pub missing_names: Vec<String>,
    pub available_total: usize,
    pub skipped_unselected: usize,
}

pub fn normalize_proxy_protocol(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "socks5" | "socks" => Some("socks5"),
        "http" | "https" => Some("http"),
        "proxycommand" => Some("proxycommand"),
        "vless" => Some("vless"),
        "hysteria2" | "hy2" => Some("hysteria2"),
        "trojan" => Some("trojan"),
        _ => None,
    }
}

pub fn parse_proxy_uri(raw: &str) -> Result<ParsedProxyNode, ProxyNodeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ProxyNodeError::EmptyInput);
    }
    let Some((scheme_raw, _)) = trimmed.split_once("://") else {
        return Err(ProxyNodeError::InvalidUri(
            "expected a URI with scheme (vless://, hy2://, or trojan://)".to_string(),
        ));
    };
    let scheme = scheme_raw.trim().to_ascii_lowercase();
    match scheme.as_str() {
        "vless" => parse_vless_uri(trimmed),
        "hy2" | "hysteria2" => parse_hysteria2_uri(trimmed),
        "trojan" => parse_trojan_uri(trimmed),
        "socks5" | "socks" => parse_basic_uri(trimmed, "socks5", 1080),
        "http" => parse_basic_uri(trimmed, "http", 8080),
        _ => Err(ProxyNodeError::UnsupportedScheme(scheme)),
    }
}

fn decode_component(input: &str) -> String {
    percent_decode_str(input).decode_utf8_lossy().into_owned()
}

fn non_empty_trimmed(value: Option<String>) -> Option<String> {
    value
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
}

fn parse_query_map(url: &Url) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for (key, value) in url.query_pairs() {
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim().to_string();
        if !key.is_empty() && !value.is_empty() {
            map.insert(key, value);
        }
    }
    map
}

fn query_bool(query: &HashMap<String, String>, keys: &[&str]) -> bool {
    keys.iter().any(|key| {
        query.get(*key).is_some_and(|value| {
            matches!(
                value.to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
    })
}

fn split_alpn(raw: Option<&str>) -> Vec<String> {
    raw.map(|value| {
        value
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(ToString::to_string)
            .collect()
    })
    .unwrap_or_default()
}

fn parse_vless_uri(raw: &str) -> Result<ParsedProxyNode, ProxyNodeError> {
    let url = Url::parse(raw).map_err(|error| ProxyNodeError::InvalidUri(error.to_string()))?;
    let host = clean_host(url.host_str())?;
    let port = url.port().unwrap_or(443);
    let uuid_str = decode_component(url.username()).trim().to_string();
    if uuid_str.is_empty() {
        return Err(ProxyNodeError::InvalidUri(
            "VLESS link is missing UUID".to_string(),
        ));
    }

    let query = parse_query_map(&url);
    let security = query
        .get("security")
        .map(|value| value.to_ascii_lowercase())
        .or_else(|| {
            if query.contains_key("pbk") {
                Some("reality".to_string())
            } else if query.contains_key("sni") {
                Some("tls".to_string())
            } else {
                Some("none".to_string())
            }
        });
    let transport = query
        .get("type")
        .map(|value| value.to_ascii_lowercase())
        .map(|value| {
            if value == "raw" {
                "tcp".to_string()
            } else {
                value
            }
        })
        .or_else(|| Some("tcp".to_string()));
    let sni = non_empty_trimmed(query.get("sni").or_else(|| query.get("peer")).cloned());
    let fingerprint = non_empty_trimmed(query.get("fp").cloned());
    let flow = non_empty_trimmed(query.get("flow").cloned());
    let encryption = non_empty_trimmed(query.get("encryption").cloned());
    let transport_path = non_empty_trimmed(query.get("path").cloned());
    let transport_host = non_empty_trimmed(query.get("host").cloned());
    let service_name = non_empty_trimmed(
        query
            .get("servicename")
            .or_else(|| query.get("service_name"))
            .cloned(),
    );
    let reality_public_key = non_empty_trimmed(query.get("pbk").cloned());
    let reality_short_id = non_empty_trimmed(query.get("sid").cloned());
    let alpn = split_alpn(query.get("alpn").map(String::as_str));
    let insecure = query_bool(&query, &["allowinsecure", "insecure", "skip-cert-verify"]);

    let name = url
        .fragment()
        .map(decode_component)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| format!("VLESS {host}:{port}"));

    let options = ProxyNodeOptions {
        sni,
        insecure,
        alpn,
        fingerprint,
        security,
        flow,
        encryption,
        transport,
        transport_path,
        transport_host,
        service_name,
        reality_public_key,
        reality_short_id,
        ..ProxyNodeOptions::default()
    };

    Ok(ParsedProxyNode {
        source_key: name.clone(),
        name,
        protocol: "vless".to_string(),
        host,
        port,
        username: None,
        password: Some(uuid_str.into()),
        node_options: if options.is_empty() {
            None
        } else {
            Some(options)
        },
    })
}

fn parse_hysteria2_uri(raw: &str) -> Result<ParsedProxyNode, ProxyNodeError> {
    let normalized = if let Some(rest) = raw.strip_prefix("hy2://") {
        format!("hysteria2://{rest}")
    } else if let Some(rest) = raw.strip_prefix("HY2://") {
        format!("hysteria2://{rest}")
    } else {
        raw.to_string()
    };
    let url =
        Url::parse(&normalized).map_err(|error| ProxyNodeError::InvalidUri(error.to_string()))?;
    let host = clean_host(url.host_str())?;
    let port = url.port().unwrap_or(443);

    let auth = match (url.username(), url.password()) {
        ("", Some(pass)) => decode_component(pass),
        (user, Some(pass)) => {
            format!("{}:{}", decode_component(user), decode_component(pass))
        }
        (user, None) => decode_component(user),
    };
    let auth = auth.trim().to_string();
    if auth.is_empty() {
        return Err(ProxyNodeError::InvalidUri(
            "Hysteria2 link is missing authentication password".to_string(),
        ));
    }

    let query = parse_query_map(&url);
    let sni = non_empty_trimmed(query.get("sni").or_else(|| query.get("peer")).cloned());
    let insecure = query_bool(&query, &["insecure", "allowinsecure", "skip-cert-verify"]);
    let obfs_type = non_empty_trimmed(query.get("obfs").cloned())
        .filter(|value| !value.eq_ignore_ascii_case("none"));
    let obfs_password = non_empty_trimmed(
        query
            .get("obfs-password")
            .or_else(|| query.get("obfs_password"))
            .cloned(),
    )
    .map(SecretString::from);
    let ports = non_empty_trimmed(query.get("mport").or_else(|| query.get("ports")).cloned());
    let pin_sha256 = non_empty_trimmed(
        query
            .get("pinsha256")
            .or_else(|| query.get("pin_sha256"))
            .cloned(),
    );
    let alpn = split_alpn(query.get("alpn").map(String::as_str));
    let up_mbps = query.get("upmbps").and_then(|value| parse_mbps(value));
    let down_mbps = query.get("downmbps").and_then(|value| parse_mbps(value));

    let name = url
        .fragment()
        .map(decode_component)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| format!("Hysteria2 {host}:{port}"));

    let options = ProxyNodeOptions {
        sni,
        insecure,
        alpn,
        obfs_type,
        obfs_password,
        ports,
        pin_sha256,
        up_mbps,
        down_mbps,
        ..ProxyNodeOptions::default()
    };

    Ok(ParsedProxyNode {
        source_key: name.clone(),
        name,
        protocol: "hysteria2".to_string(),
        host,
        port,
        username: None,
        password: Some(auth.into()),
        node_options: if options.is_empty() {
            None
        } else {
            Some(options)
        },
    })
}

fn parse_trojan_uri(raw: &str) -> Result<ParsedProxyNode, ProxyNodeError> {
    let url = Url::parse(raw).map_err(|error| ProxyNodeError::InvalidUri(error.to_string()))?;
    let host = clean_host(url.host_str())?;
    let port = url.port().unwrap_or(443);

    let password = match (url.username(), url.password()) {
        ("", Some(pass)) => decode_component(pass),
        (user, Some(pass)) => {
            format!("{}:{}", decode_component(user), decode_component(pass))
        }
        (user, None) => decode_component(user),
    };
    let password = password.trim().to_string();
    if password.is_empty() {
        return Err(ProxyNodeError::InvalidUri(
            "Trojan link is missing password".to_string(),
        ));
    }

    let query = parse_query_map(&url);
    let security = query
        .get("security")
        .map(|value| value.to_ascii_lowercase())
        .or_else(|| {
            if query.contains_key("pbk") {
                Some("reality".to_string())
            } else {
                Some("tls".to_string())
            }
        });
    let transport = query
        .get("type")
        .map(|value| value.to_ascii_lowercase())
        .map(|value| {
            if value == "raw" {
                "tcp".to_string()
            } else {
                value
            }
        })
        .or_else(|| Some("tcp".to_string()));
    let sni = non_empty_trimmed(query.get("sni").or_else(|| query.get("peer")).cloned());
    let fingerprint = non_empty_trimmed(
        query
            .get("fp")
            .or_else(|| query.get("fingerprint"))
            .cloned(),
    );
    let transport_path = non_empty_trimmed(query.get("path").cloned());
    let transport_host = non_empty_trimmed(query.get("host").cloned());
    let service_name = non_empty_trimmed(
        query
            .get("servicename")
            .or_else(|| query.get("service_name"))
            .cloned(),
    );
    let reality_public_key = non_empty_trimmed(query.get("pbk").cloned());
    let reality_short_id = non_empty_trimmed(query.get("sid").cloned());
    let alpn = split_alpn(query.get("alpn").map(String::as_str));
    let insecure = query_bool(&query, &["allowinsecure", "insecure", "skip-cert-verify"]);

    let name = url
        .fragment()
        .map(decode_component)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| format!("Trojan {host}:{port}"));

    let options = ProxyNodeOptions {
        sni,
        insecure,
        alpn,
        fingerprint,
        security,
        transport,
        transport_path,
        transport_host,
        service_name,
        reality_public_key,
        reality_short_id,
        ..ProxyNodeOptions::default()
    };

    Ok(ParsedProxyNode {
        source_key: name.clone(),
        name,
        protocol: "trojan".to_string(),
        host,
        port,
        username: None,
        password: Some(password.into()),
        node_options: if options.is_empty() {
            None
        } else {
            Some(options)
        },
    })
}

fn parse_basic_uri(
    raw: &str,
    protocol: &str,
    default_port: u16,
) -> Result<ParsedProxyNode, ProxyNodeError> {
    let url = Url::parse(raw).map_err(|error| ProxyNodeError::InvalidUri(error.to_string()))?;
    let host = clean_host(url.host_str())?;
    let port = url.port().unwrap_or(default_port);
    let username = non_empty_trimmed(Some(decode_component(url.username())));
    let password = url
        .password()
        .map(decode_component)
        .filter(|value| !value.is_empty())
        .map(SecretString::from);
    let name = url
        .fragment()
        .map(decode_component)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| format!("{} {host}:{port}", protocol.to_uppercase()));
    Ok(ParsedProxyNode {
        source_key: name.clone(),
        name,
        protocol: protocol.to_string(),
        host,
        port,
        username,
        password,
        node_options: None,
    })
}

fn clean_host(host: Option<&str>) -> Result<String, ProxyNodeError> {
    let Some(host) = host else {
        return Err(ProxyNodeError::InvalidUri("missing host".to_string()));
    };
    let trimmed = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if trimmed.is_empty() {
        return Err(ProxyNodeError::InvalidUri("missing host".to_string()));
    }
    Ok(trimmed)
}

fn parse_mbps(raw: &str) -> Option<u32> {
    let digits: String = raw
        .trim()
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
    digits.parse::<u32>().ok().filter(|value| *value > 0)
}

pub fn format_proxy_uri(proxy: &ProxyConfig) -> Option<String> {
    let host = if proxy.host.contains(':') && !proxy.host.starts_with('[') {
        format!("[{}]", proxy.host)
    } else {
        proxy.host.clone()
    };
    let encode = |value: &str| utf8_percent_encode(value, NON_ALPHANUMERIC).to_string();
    let opts = proxy.node_options.as_ref();
    let mut params: Vec<(String, String)> = Vec::new();
    match proxy.protocol.as_str() {
        "vless" => {
            let uuid = proxy.password.as_deref().unwrap_or_default();
            if uuid.is_empty() || proxy.host.is_empty() || proxy.port == 0 {
                return None;
            }
            if let Some(opts) = opts {
                params.push((
                    "encryption".to_string(),
                    opts.encryption
                        .clone()
                        .unwrap_or_else(|| "none".to_string()),
                ));
                if let Some(security) = opts.security.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("security".to_string(), security.to_string()));
                }
                if let Some(transport) = opts.transport.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("type".to_string(), transport.to_string()));
                }
                if let Some(sni) = opts.sni.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("sni".to_string(), sni.to_string()));
                }
                if let Some(fp) = opts.fingerprint.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("fp".to_string(), fp.to_string()));
                }
                if let Some(flow) = opts.flow.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("flow".to_string(), flow.to_string()));
                }
                if let Some(pbk) = opts.reality_public_key.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("pbk".to_string(), pbk.to_string()));
                }
                if let Some(sid) = opts.reality_short_id.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("sid".to_string(), sid.to_string()));
                }
                if let Some(path) = opts.transport_path.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("path".to_string(), path.to_string()));
                }
                if let Some(thost) = opts.transport_host.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("host".to_string(), thost.to_string()));
                }
                if let Some(service) = opts.service_name.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("serviceName".to_string(), service.to_string()));
                }
                if !opts.alpn.is_empty() {
                    params.push(("alpn".to_string(), opts.alpn.join(",")));
                }
                if opts.insecure {
                    params.push(("allowInsecure".to_string(), "1".to_string()));
                }
            }
            let query = params
                .into_iter()
                .map(|(k, v)| format!("{k}={}", encode(&v)))
                .collect::<Vec<_>>()
                .join("&");
            let suffix = if query.is_empty() {
                String::new()
            } else {
                format!("?{query}")
            };
            let frag = if proxy.name.trim().is_empty() {
                String::new()
            } else {
                format!("#{}", encode(proxy.name.trim()))
            };
            Some(format!(
                "vless://{}@{}:{}{suffix}{frag}",
                encode(uuid),
                host,
                proxy.port
            ))
        }
        "hysteria2" => {
            let password = proxy.password.as_deref().unwrap_or_default();
            if password.is_empty() || proxy.host.is_empty() || proxy.port == 0 {
                return None;
            }
            if let Some(opts) = opts {
                if let Some(sni) = opts.sni.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("sni".to_string(), sni.to_string()));
                }
                if opts.insecure {
                    params.push(("insecure".to_string(), "1".to_string()));
                }
                if let Some(obfs) = opts.obfs_type.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("obfs".to_string(), obfs.to_string()));
                }
                if let Some(obfs_pw) = opts.obfs_password.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("obfs-password".to_string(), obfs_pw.to_string()));
                }
                if let Some(ports) = opts.ports.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("mport".to_string(), ports.to_string()));
                }
                if let Some(pin) = opts.pin_sha256.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("pinSHA256".to_string(), pin.to_string()));
                }
                if !opts.alpn.is_empty() {
                    params.push(("alpn".to_string(), opts.alpn.join(",")));
                }
            }
            let query = params
                .into_iter()
                .map(|(k, v)| format!("{k}={}", encode(&v)))
                .collect::<Vec<_>>()
                .join("&");
            let suffix = if query.is_empty() {
                String::new()
            } else {
                format!("?{query}")
            };
            let frag = if proxy.name.trim().is_empty() {
                String::new()
            } else {
                format!("#{}", encode(proxy.name.trim()))
            };
            Some(format!(
                "hy2://{}@{}:{}{suffix}{frag}",
                encode(password),
                host,
                proxy.port
            ))
        }
        "trojan" => {
            let password = proxy.password.as_deref().unwrap_or_default();
            if password.is_empty() || proxy.host.is_empty() || proxy.port == 0 {
                return None;
            }
            if let Some(opts) = opts {
                if let Some(security) = opts.security.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("security".to_string(), security.to_string()));
                }
                if let Some(transport) = opts.transport.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("type".to_string(), transport.to_string()));
                }
                if let Some(sni) = opts.sni.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("sni".to_string(), sni.to_string()));
                }
                if let Some(fp) = opts.fingerprint.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("fp".to_string(), fp.to_string()));
                }
                if let Some(pbk) = opts.reality_public_key.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("pbk".to_string(), pbk.to_string()));
                }
                if let Some(sid) = opts.reality_short_id.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("sid".to_string(), sid.to_string()));
                }
                if let Some(path) = opts.transport_path.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("path".to_string(), path.to_string()));
                }
                if let Some(thost) = opts.transport_host.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("host".to_string(), thost.to_string()));
                }
                if let Some(service) = opts.service_name.as_deref().filter(|v| !v.is_empty()) {
                    params.push(("serviceName".to_string(), service.to_string()));
                }
                if !opts.alpn.is_empty() {
                    params.push(("alpn".to_string(), opts.alpn.join(",")));
                }
                if opts.insecure {
                    params.push(("allowInsecure".to_string(), "1".to_string()));
                }
            }
            let query = params
                .into_iter()
                .map(|(k, v)| format!("{k}={}", encode(&v)))
                .collect::<Vec<_>>()
                .join("&");
            let suffix = if query.is_empty() {
                String::new()
            } else {
                format!("?{query}")
            };
            let frag = if proxy.name.trim().is_empty() {
                String::new()
            } else {
                format!("#{}", encode(proxy.name.trim()))
            };
            Some(format!(
                "trojan://{}@{}:{}{suffix}{frag}",
                encode(password),
                host,
                proxy.port
            ))
        }
        _ => None,
    }
}

pub fn parse_subscription_content(raw: &str) -> Result<ParsedSubscription, ProxyNodeError> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Err(ProxyNodeError::EmptyInput);
    }

    // 1. sing-box JSON format
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
            let parsed = parse_singbox_subscription(&value);
            if !parsed.nodes.is_empty() || parsed.skipped_unsupported > 0 {
                return finalize_subscription(parsed);
            }
        }
    }

    // 2. Clash / Mihomo YAML format
    if looks_like_clash_yaml(trimmed) {
        let parsed = parse_clash_yaml_subscription(trimmed);
        if !parsed.nodes.is_empty() || parsed.skipped_unsupported > 0 {
            return finalize_subscription(parsed);
        }
    }

    // 3. Plain URI lines
    if contains_proxy_uri_lines(trimmed) {
        let parsed = parse_uri_lines(trimmed);
        return finalize_subscription(parsed);
    }

    // 4. Base64-encoded URI lines
    if let Some(decoded) = try_decode_base64_text(trimmed) {
        let decoded_trimmed = decoded.trim().trim_start_matches('\u{feff}');
        if decoded_trimmed.starts_with('{') || decoded_trimmed.starts_with('[') {
            if let Ok(value) = serde_json::from_str::<Value>(decoded_trimmed) {
                let parsed = parse_singbox_subscription(&value);
                if !parsed.nodes.is_empty() || parsed.skipped_unsupported > 0 {
                    return finalize_subscription(parsed);
                }
            }
        }
        if looks_like_clash_yaml(decoded_trimmed) {
            let parsed = parse_clash_yaml_subscription(decoded_trimmed);
            if !parsed.nodes.is_empty() || parsed.skipped_unsupported > 0 {
                return finalize_subscription(parsed);
            }
        }
        let parsed = parse_uri_lines(decoded_trimmed);
        return finalize_subscription(parsed);
    }

    Err(ProxyNodeError::NoSupportedNodes)
}

fn finalize_subscription(
    mut parsed: ParsedSubscription,
) -> Result<ParsedSubscription, ProxyNodeError> {
    if parsed.nodes.is_empty() {
        return Err(ProxyNodeError::NoSupportedNodes);
    }
    assign_unique_source_keys(&mut parsed.nodes);
    Ok(parsed)
}

fn assign_unique_source_keys(nodes: &mut [ParsedProxyNode]) {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for node in nodes {
        let base = if node.name.trim().is_empty() {
            format!("{}:{}:{}", node.protocol, node.host, node.port)
        } else {
            node.name.trim().to_string()
        };
        let entry = counts.entry(base.clone()).or_insert(0);
        *entry += 1;
        node.source_key = if *entry == 1 {
            base
        } else {
            format!("{base}#{entry}")
        };
    }
}

fn contains_proxy_uri_lines(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim().to_ascii_lowercase();
        line.starts_with("vless://")
            || line.starts_with("hy2://")
            || line.starts_with("hysteria2://")
            || line.starts_with("vmess://")
            || line.starts_with("trojan://")
            || line.starts_with("ss://")
            || line.starts_with("ssr://")
            || line.starts_with("socks5://")
            || line.starts_with("http://")
    })
}

fn parse_uri_lines(text: &str) -> ParsedSubscription {
    let mut nodes = Vec::new();
    let mut skipped_unsupported = 0usize;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || !line.contains("://") {
            continue;
        }
        match parse_proxy_uri(line) {
            Ok(node) if matches!(node.protocol.as_str(), "vless" | "hysteria2" | "trojan") => {
                nodes.push(node);
            }
            Ok(_) | Err(ProxyNodeError::UnsupportedScheme(_)) => {
                skipped_unsupported += 1;
            }
            Err(_) => {
                skipped_unsupported += 1;
            }
        }
    }
    ParsedSubscription {
        nodes,
        skipped_unsupported,
    }
}

fn try_decode_base64_text(raw: &str) -> Option<String> {
    let compact: String = raw.chars().filter(|ch| !ch.is_whitespace()).collect();
    if compact.len() < 8 {
        return None;
    }
    let engines = [
        base64::engine::general_purpose::STANDARD,
        base64::engine::general_purpose::STANDARD_NO_PAD,
        base64::engine::general_purpose::URL_SAFE,
        base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ];
    for engine in engines {
        if let Ok(bytes) = engine.decode(compact.as_bytes()) {
            if let Ok(text) = String::from_utf8(bytes) {
                return Some(text);
            }
        }
    }
    // Retry with stripped padding in case input had stray '=' characters.
    let unpadded = compact.trim_end_matches('=');
    for engine in [
        base64::engine::general_purpose::STANDARD_NO_PAD,
        base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(bytes) = engine.decode(unpadded.as_bytes()) {
            if let Ok(text) = String::from_utf8(bytes) {
                return Some(text);
            }
        }
    }
    None
}

fn parse_singbox_subscription(value: &Value) -> ParsedSubscription {
    let items = value
        .get("outbounds")
        .and_then(Value::as_array)
        .or_else(|| value.as_array());
    let Some(items) = items else {
        return ParsedSubscription {
            nodes: Vec::new(),
            skipped_unsupported: 0,
        };
    };

    let mut nodes = Vec::new();
    let mut skipped_unsupported = 0usize;
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(kind) = obj.get("type").and_then(Value::as_str) else {
            continue;
        };
        match kind.to_ascii_lowercase().as_str() {
            "vless" => {
                if let Some(node) = parse_singbox_vless(obj) {
                    nodes.push(node);
                } else {
                    skipped_unsupported += 1;
                }
            }
            "hysteria2" => {
                if let Some(node) = parse_singbox_hysteria2(obj) {
                    nodes.push(node);
                } else {
                    skipped_unsupported += 1;
                }
            }
            "trojan" => {
                if let Some(node) = parse_singbox_trojan(obj) {
                    nodes.push(node);
                } else {
                    skipped_unsupported += 1;
                }
            }
            "direct" | "block" | "dns" | "selector" | "urltest" => {}
            _ => skipped_unsupported += 1,
        }
    }

    ParsedSubscription {
        nodes,
        skipped_unsupported,
    }
}

fn json_string(obj: &Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn json_u16(obj: &Map<String, Value>, key: &str) -> Option<u16> {
    obj.get(key).and_then(|value| {
        value
            .as_u64()
            .and_then(|num| u16::try_from(num).ok())
            .or_else(|| value.as_str().and_then(|s| s.trim().parse::<u16>().ok()))
    })
}

fn json_u32(obj: &Map<String, Value>, key: &str) -> Option<u32> {
    obj.get(key).and_then(|value| {
        value
            .as_u64()
            .and_then(|num| u32::try_from(num).ok())
            .or_else(|| value.as_str().and_then(parse_mbps))
    })
}

fn json_string_list(obj: &Map<String, Value>, key: &str) -> Vec<String> {
    match obj.get(key) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(ToString::to_string)
            .collect(),
        Some(Value::String(text)) => split_alpn(Some(text)),
        _ => Vec::new(),
    }
}

fn parse_singbox_vless(obj: &Map<String, Value>) -> Option<ParsedProxyNode> {
    let host = json_string(obj, "server")?;
    let port = json_u16(obj, "server_port")?;
    let uuid = json_string(obj, "uuid")?;
    let name = json_string(obj, "tag").unwrap_or_else(|| format!("VLESS {host}:{port}"));

    let mut opts = ProxyNodeOptions {
        flow: json_string(obj, "flow"),
        encryption: Some("none".to_string()),
        ..ProxyNodeOptions::default()
    };

    if let Some(tls) = obj.get("tls").and_then(Value::as_object) {
        let enabled = tls.get("enabled").and_then(Value::as_bool).unwrap_or(false);
        if enabled {
            opts.sni = json_string(tls, "server_name");
            opts.insecure = tls
                .get("insecure")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            opts.alpn = json_string_list(tls, "alpn");
            if let Some(utls) = tls.get("utls").and_then(Value::as_object) {
                if utls.get("enabled").and_then(Value::as_bool).unwrap_or(true) {
                    opts.fingerprint = json_string(utls, "fingerprint");
                }
            }
            if let Some(reality) = tls.get("reality").and_then(Value::as_object) {
                if reality
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    opts.security = Some("reality".to_string());
                    opts.reality_public_key = json_string(reality, "public_key");
                    opts.reality_short_id = json_string(reality, "short_id");
                } else {
                    opts.security = Some("tls".to_string());
                }
            } else {
                opts.security = Some("tls".to_string());
            }
        } else {
            opts.security = Some("none".to_string());
        }
    } else {
        opts.security = Some("none".to_string());
    }

    if let Some(transport) = obj.get("transport").and_then(Value::as_object) {
        let kind = json_string(transport, "type").map(|v| v.to_ascii_lowercase());
        opts.transport = kind.clone().or_else(|| Some("tcp".to_string()));
        opts.transport_path = json_string(transport, "path");
        opts.service_name = json_string(transport, "service_name");
        opts.transport_host = json_string(transport, "host").or_else(|| {
            transport
                .get("headers")
                .and_then(Value::as_object)
                .and_then(|headers| {
                    headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                        .and_then(|(_, v)| {
                            v.as_str().map(ToString::to_string).or_else(|| {
                                v.as_array()
                                    .and_then(|arr| arr.first())
                                    .and_then(Value::as_str)
                                    .map(ToString::to_string)
                            })
                        })
                })
        });
    } else {
        opts.transport = Some("tcp".to_string());
    }

    Some(ParsedProxyNode {
        source_key: name.clone(),
        name,
        protocol: "vless".to_string(),
        host,
        port,
        username: None,
        password: Some(uuid.into()),
        node_options: Some(opts),
    })
}

fn parse_singbox_hysteria2(obj: &Map<String, Value>) -> Option<ParsedProxyNode> {
    let host = json_string(obj, "server")?;
    let port = json_u16(obj, "server_port").unwrap_or(443);
    let password = json_string(obj, "password")?;
    let name = json_string(obj, "tag").unwrap_or_else(|| format!("Hysteria2 {host}:{port}"));

    let mut opts = ProxyNodeOptions {
        up_mbps: json_u32(obj, "up_mbps"),
        down_mbps: json_u32(obj, "down_mbps"),
        ..ProxyNodeOptions::default()
    };

    if let Some(ports_arr) = obj.get("server_ports").and_then(Value::as_array) {
        let joined: Vec<String> = ports_arr
            .iter()
            .filter_map(Value::as_str)
            .map(|item| item.trim().replace(':', "-"))
            .filter(|item| !item.is_empty())
            .collect();
        if !joined.is_empty() {
            opts.ports = Some(joined.join(","));
        }
    }

    if let Some(obfs) = obj.get("obfs").and_then(Value::as_object) {
        opts.obfs_type = json_string(obfs, "type");
        opts.obfs_password = json_string(obfs, "password").map(SecretString::from);
    }

    if let Some(tls) = obj.get("tls").and_then(Value::as_object) {
        opts.sni = json_string(tls, "server_name");
        opts.insecure = tls
            .get("insecure")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        opts.alpn = json_string_list(tls, "alpn");
    }

    Some(ParsedProxyNode {
        source_key: name.clone(),
        name,
        protocol: "hysteria2".to_string(),
        host,
        port,
        username: None,
        password: Some(password.into()),
        node_options: if opts.is_empty() { None } else { Some(opts) },
    })
}

fn parse_singbox_trojan(obj: &Map<String, Value>) -> Option<ParsedProxyNode> {
    let host = json_string(obj, "server")?;
    let port = json_u16(obj, "server_port").unwrap_or(443);
    let password = json_string(obj, "password")?;
    let name = json_string(obj, "tag").unwrap_or_else(|| format!("Trojan {host}:{port}"));

    let mut opts = ProxyNodeOptions::default();
    if let Some(tls) = obj.get("tls").and_then(Value::as_object) {
        let enabled = tls.get("enabled").and_then(Value::as_bool).unwrap_or(true);
        if enabled {
            opts.sni = json_string(tls, "server_name");
            opts.insecure = tls
                .get("insecure")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            opts.alpn = json_string_list(tls, "alpn");
            if let Some(utls) = tls.get("utls").and_then(Value::as_object) {
                if utls.get("enabled").and_then(Value::as_bool).unwrap_or(true) {
                    opts.fingerprint = json_string(utls, "fingerprint");
                }
            }
            if let Some(reality) = tls.get("reality").and_then(Value::as_object) {
                if reality
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    opts.security = Some("reality".to_string());
                    opts.reality_public_key = json_string(reality, "public_key");
                    opts.reality_short_id = json_string(reality, "short_id");
                } else {
                    opts.security = Some("tls".to_string());
                }
            } else {
                opts.security = Some("tls".to_string());
            }
        } else {
            opts.security = Some("none".to_string());
        }
    } else {
        opts.security = Some("tls".to_string());
    }

    if let Some(transport) = obj.get("transport").and_then(Value::as_object) {
        let kind = json_string(transport, "type").map(|v| v.to_ascii_lowercase());
        opts.transport = kind.or_else(|| Some("tcp".to_string()));
        opts.transport_path = json_string(transport, "path");
        opts.service_name = json_string(transport, "service_name");
        opts.transport_host = json_string(transport, "host").or_else(|| {
            transport
                .get("headers")
                .and_then(Value::as_object)
                .and_then(|headers| {
                    headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                        .and_then(|(_, v)| {
                            v.as_str().map(ToString::to_string).or_else(|| {
                                v.as_array()
                                    .and_then(|arr| arr.first())
                                    .and_then(Value::as_str)
                                    .map(ToString::to_string)
                            })
                        })
                })
        });
    } else {
        opts.transport = Some("tcp".to_string());
    }

    Some(ParsedProxyNode {
        source_key: name.clone(),
        name,
        protocol: "trojan".to_string(),
        host,
        port,
        username: None,
        password: Some(password.into()),
        node_options: Some(opts),
    })
}

fn looks_like_clash_yaml(text: &str) -> bool {
    text.lines().any(|line| {
        let trimmed = line.trim();
        trimmed == "proxies:" || trimmed.starts_with("proxies:")
    })
}

fn parse_clash_yaml_subscription(text: &str) -> ParsedSubscription {
    let mut nodes = Vec::new();
    let mut skipped_unsupported = 0usize;

    let lines: Vec<&str> = text.lines().collect();
    let Some(start_idx) = lines.iter().position(|line| {
        let trimmed = line.trim();
        !line.starts_with(' ')
            && !line.starts_with('\t')
            && (trimmed == "proxies:" || trimmed.starts_with("proxies:"))
    }) else {
        return ParsedSubscription {
            nodes,
            skipped_unsupported,
        };
    };

    let mut entries: Vec<Map<String, Value>> = Vec::new();
    let mut current: Option<Map<String, Value>> = None;
    let mut current_subkey: Option<String> = None;
    let mut current_sub_indent: usize = 0;

    for raw_line in &lines[start_idx + 1..] {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start_matches(' ').len();
        // A new top-level YAML key ends the `proxies:` section.
        if indent == 0 && !trimmed.starts_with('-') {
            break;
        }
        if let Some(rest) = trimmed.strip_prefix("- ") {
            if let Some(finished) = current.take() {
                entries.push(finished);
            }
            current_subkey = None;
            let rest = rest.trim();
            if rest.starts_with('{') && rest.ends_with('}') {
                if let Some(map) = parse_yaml_flow_map(rest) {
                    entries.push(map);
                }
            } else {
                let mut map = Map::new();
                if let Some((k, v)) = split_yaml_kv(rest) {
                    insert_yaml_kv(&mut map, k, v);
                }
                current = Some(map);
            }
            continue;
        }
        let Some(map) = current.as_mut() else {
            continue;
        };

        if let Some(ref subkey) = current_subkey {
            if indent > current_sub_indent {
                if let Some(item) = trimmed.strip_prefix("- ") {
                    let entry = map
                        .entry(subkey.clone())
                        .or_insert_with(|| Value::Array(Vec::new()));
                    if let Value::Array(arr) = entry {
                        arr.push(parse_yaml_scalar(item.trim()));
                    }
                    continue;
                }
                if let Some((k, v)) = split_yaml_kv(trimmed) {
                    let entry = map
                        .entry(subkey.clone())
                        .or_insert_with(|| Value::Object(Map::new()));
                    if let Value::Object(submap) = entry {
                        insert_yaml_kv(submap, k, v);
                    }
                    continue;
                }
            } else {
                current_subkey = None;
            }
        }

        if let Some((k, v)) = split_yaml_kv(trimmed) {
            if v.is_empty() {
                current_subkey = Some(k.to_string());
                current_sub_indent = indent;
            } else {
                insert_yaml_kv(map, k, v);
            }
        }
    }
    if let Some(finished) = current.take() {
        entries.push(finished);
    }

    for entry in entries {
        let Some(kind) = json_string(&entry, "type") else {
            continue;
        };
        match kind.to_ascii_lowercase().as_str() {
            "vless" => {
                if let Some(node) = parse_clash_vless(&entry) {
                    nodes.push(node);
                } else {
                    skipped_unsupported += 1;
                }
            }
            "hysteria2" | "hy2" => {
                if let Some(node) = parse_clash_hysteria2(&entry) {
                    nodes.push(node);
                } else {
                    skipped_unsupported += 1;
                }
            }
            "trojan" => {
                if let Some(node) = parse_clash_trojan(&entry) {
                    nodes.push(node);
                } else {
                    skipped_unsupported += 1;
                }
            }
            _ => skipped_unsupported += 1,
        }
    }

    ParsedSubscription {
        nodes,
        skipped_unsupported,
    }
}

fn split_yaml_kv(line: &str) -> Option<(&str, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b':' if !in_single && !in_double => {
                if i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace() {
                    let key = strip_yaml_quotes(line[..i].trim());
                    let val = strip_yaml_comment(line[i + 1..].trim());
                    return Some((key, val));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn strip_yaml_quotes(value: &str) -> &str {
    if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

fn strip_yaml_comment(value: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = value.as_bytes();
    for i in 0..bytes.len() {
        match bytes[i] {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                return value[..i].trim();
            }
            _ => {}
        }
    }
    value.trim()
}

fn insert_yaml_kv(map: &mut Map<String, Value>, key: &str, raw_val: &str) {
    let val = raw_val.trim();
    let parsed = if val.starts_with('{') && val.ends_with('}') {
        parse_yaml_flow_map(val)
            .map(Value::Object)
            .unwrap_or_else(|| parse_yaml_scalar(val))
    } else if val.starts_with('[') && val.ends_with(']') {
        parse_yaml_flow_list(val)
    } else {
        parse_yaml_scalar(val)
    };
    map.insert(key.to_string(), parsed);
}

fn parse_yaml_flow_map(text: &str) -> Option<Map<String, Value>> {
    let inner = text.trim().strip_prefix('{')?.strip_suffix('}')?.trim();
    let mut map = Map::new();
    for part in split_top_level(inner, ',') {
        if let Some((k, v)) = split_yaml_kv(part.trim()) {
            insert_yaml_kv(&mut map, k, v);
        }
    }
    Some(map)
}

fn parse_yaml_flow_list(text: &str) -> Value {
    let inner = text
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or_default()
        .trim();
    if inner.is_empty() {
        return Value::Array(Vec::new());
    }
    Value::Array(
        split_top_level(inner, ',')
            .into_iter()
            .map(|item| parse_yaml_scalar(item.trim()))
            .collect(),
    )
}

fn split_top_level(text: &str, delimiter: char) -> Vec<&str> {
    let mut result = Vec::new();
    let mut start = 0usize;
    let mut depth_brace = 0i32;
    let mut depth_bracket = 0i32;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '{' if !in_single && !in_double => depth_brace += 1,
            '}' if !in_single && !in_double => depth_brace -= 1,
            '[' if !in_single && !in_double => depth_bracket += 1,
            ']' if !in_single && !in_double => depth_bracket -= 1,
            c if c == delimiter
                && !in_single
                && !in_double
                && depth_brace == 0
                && depth_bracket == 0 =>
            {
                result.push(&text[start..idx]);
                start = idx + ch.len_utf8();
            }
            _ => {}
        }
    }
    if start <= text.len() {
        let tail = text[start..].trim();
        if !tail.is_empty() {
            result.push(tail);
        }
    }
    result
}

fn parse_yaml_scalar(raw: &str) -> Value {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "null" || trimmed == "~" {
        return Value::Null;
    }
    if (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
        || (trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2)
    {
        if trimmed.starts_with('"') {
            if let Ok(unescaped) = serde_json::from_str::<String>(trimmed) {
                return Value::String(unescaped);
            }
        }
        return Value::String(trimmed[1..trimmed.len() - 1].replace("''", "'").to_string());
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        _ => {
            if let Ok(num) = trimmed.parse::<u64>() {
                Value::Number(num.into())
            } else {
                Value::String(trimmed.to_string())
            }
        }
    }
}

fn clash_bool(obj: &Map<String, Value>, key: &str) -> bool {
    match obj.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_u64() == Some(1),
        Some(Value::String(s)) => matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1"),
        _ => false,
    }
}

fn parse_clash_vless(obj: &Map<String, Value>) -> Option<ParsedProxyNode> {
    let host = json_string(obj, "server")?;
    let port = json_u16(obj, "port")?;
    let uuid = json_string(obj, "uuid")?;
    let name = json_string(obj, "name").unwrap_or_else(|| format!("VLESS {host}:{port}"));

    let reality_opts = obj.get("reality-opts").and_then(Value::as_object);
    let tls_enabled = clash_bool(obj, "tls") || reality_opts.is_some();
    let security = if reality_opts.is_some() {
        Some("reality".to_string())
    } else if tls_enabled {
        Some("tls".to_string())
    } else {
        Some("none".to_string())
    };
    let sni = json_string(obj, "servername").or_else(|| json_string(obj, "sni"));
    let fingerprint =
        json_string(obj, "client-fingerprint").or_else(|| json_string(obj, "fingerprint"));
    let flow = json_string(obj, "flow");
    let transport = json_string(obj, "network")
        .map(|v| v.to_ascii_lowercase())
        .or_else(|| Some("tcp".to_string()));
    let alpn = json_string_list(obj, "alpn");
    let insecure = clash_bool(obj, "skip-cert-verify");

    let mut transport_path = None;
    let mut transport_host = None;
    let mut service_name = None;
    if let Some(ws) = obj.get("ws-opts").and_then(Value::as_object) {
        transport_path = json_string(ws, "path");
        transport_host = ws
            .get("headers")
            .and_then(Value::as_object)
            .and_then(|headers| {
                headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                    .and_then(|(_, v)| v.as_str().map(|s| s.trim().to_string()))
            });
    }
    if let Some(grpc) = obj.get("grpc-opts").and_then(Value::as_object) {
        service_name =
            json_string(grpc, "grpc-service-name").or_else(|| json_string(grpc, "service-name"));
    }

    let reality_public_key = reality_opts.and_then(|r| json_string(r, "public-key"));
    let reality_short_id = reality_opts.and_then(|r| json_string(r, "short-id"));

    let opts = ProxyNodeOptions {
        sni,
        insecure,
        alpn,
        fingerprint,
        security,
        flow,
        encryption: Some("none".to_string()),
        transport,
        transport_path,
        transport_host,
        service_name,
        reality_public_key,
        reality_short_id,
        ..ProxyNodeOptions::default()
    };

    Some(ParsedProxyNode {
        source_key: name.clone(),
        name,
        protocol: "vless".to_string(),
        host,
        port,
        username: None,
        password: Some(uuid.into()),
        node_options: Some(opts),
    })
}

fn parse_clash_hysteria2(obj: &Map<String, Value>) -> Option<ParsedProxyNode> {
    let host = json_string(obj, "server")?;
    let port = json_u16(obj, "port").unwrap_or(443);
    let password = json_string(obj, "password").or_else(|| json_string(obj, "auth"))?;
    let name = json_string(obj, "name").unwrap_or_else(|| format!("Hysteria2 {host}:{port}"));

    let opts = ProxyNodeOptions {
        sni: json_string(obj, "sni").or_else(|| json_string(obj, "servername")),
        insecure: clash_bool(obj, "skip-cert-verify"),
        alpn: json_string_list(obj, "alpn"),
        obfs_type: json_string(obj, "obfs").filter(|v| !v.eq_ignore_ascii_case("none")),
        obfs_password: json_string(obj, "obfs-password").map(SecretString::from),
        ports: json_string(obj, "ports"),
        pin_sha256: json_string(obj, "fingerprint"),
        up_mbps: json_u32(obj, "up"),
        down_mbps: json_u32(obj, "down"),
        ..ProxyNodeOptions::default()
    };

    Some(ParsedProxyNode {
        source_key: name.clone(),
        name,
        protocol: "hysteria2".to_string(),
        host,
        port,
        username: None,
        password: Some(password.into()),
        node_options: if opts.is_empty() { None } else { Some(opts) },
    })
}

fn parse_clash_trojan(obj: &Map<String, Value>) -> Option<ParsedProxyNode> {
    let host = json_string(obj, "server")?;
    let port = json_u16(obj, "port").unwrap_or(443);
    let password = json_string(obj, "password")?;
    let name = json_string(obj, "name").unwrap_or_else(|| format!("Trojan {host}:{port}"));

    let reality_opts = obj.get("reality-opts").and_then(Value::as_object);
    let security = if reality_opts.is_some() {
        Some("reality".to_string())
    } else {
        Some("tls".to_string())
    };
    let sni = json_string(obj, "sni").or_else(|| json_string(obj, "servername"));
    let fingerprint =
        json_string(obj, "client-fingerprint").or_else(|| json_string(obj, "fingerprint"));
    let transport = json_string(obj, "network")
        .map(|v| v.to_ascii_lowercase())
        .or_else(|| Some("tcp".to_string()));
    let alpn = json_string_list(obj, "alpn");
    let insecure = clash_bool(obj, "skip-cert-verify");

    let mut transport_path = None;
    let mut transport_host = None;
    let mut service_name = None;
    if let Some(ws) = obj.get("ws-opts").and_then(Value::as_object) {
        transport_path = json_string(ws, "path");
        transport_host = ws
            .get("headers")
            .and_then(Value::as_object)
            .and_then(|headers| {
                headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                    .and_then(|(_, v)| v.as_str().map(|s| s.trim().to_string()))
            });
    }
    if let Some(grpc) = obj.get("grpc-opts").and_then(Value::as_object) {
        service_name =
            json_string(grpc, "grpc-service-name").or_else(|| json_string(grpc, "service-name"));
    }

    let reality_public_key = reality_opts.and_then(|r| json_string(r, "public-key"));
    let reality_short_id = reality_opts.and_then(|r| json_string(r, "short-id"));

    let opts = ProxyNodeOptions {
        sni,
        insecure,
        alpn,
        fingerprint,
        security,
        transport,
        transport_path,
        transport_host,
        service_name,
        reality_public_key,
        reality_short_id,
        ..ProxyNodeOptions::default()
    };

    Some(ParsedProxyNode {
        source_key: name.clone(),
        name,
        protocol: "trojan".to_string(),
        host,
        port,
        username: None,
        password: Some(password.into()),
        node_options: Some(opts),
    })
}

fn update_proxy_connection_fields(target: &mut ProxyConfig, source: &ParsedProxyNode) -> bool {
    let custom_name = target.subscription_custom_name.unwrap_or(false);
    let next_name = if custom_name {
        target.name.clone()
    } else {
        source.name.clone()
    };
    let changed = target.name != next_name
        || target.protocol != source.protocol
        || target.host != source.host
        || target.port != source.port
        || target.username != source.username
        || target.password != source.password
        || target.node_options != source.node_options
        || target.subscription_node_key.as_deref() != Some(source.source_key.as_str());

    target.name = next_name;
    target.protocol = source.protocol.clone();
    target.host = source.host.clone();
    target.port = source.port;
    target.username = source.username.clone();
    target.password = source.password.clone();
    target.node_options = source.node_options.clone();
    target.subscription_node_key = Some(source.source_key.clone());
    changed
}

/// Applies the user's explicit node selection from a subscription.
///
/// - Checked nodes that are already saved keep their existing `id`, custom group, and custom name.
/// - Newly checked nodes are added and linked to `subscription_id`.
/// - Unchecked nodes that previously belonged to `subscription_id` are removed.
/// - Nodes from other subscriptions or manually created proxies are never modified.
/// - Unchecked nodes from the subscription are never added.
pub fn apply_subscription_selection(
    existing: &[ProxyConfig],
    subscription_id: &str,
    default_group_id: Option<&str>,
    fetched: &[ParsedProxyNode],
    selected_keys: &HashSet<String>,
) -> SubscriptionSelectionOutcome {
    let fetched_by_key: HashMap<&str, &ParsedProxyNode> = fetched
        .iter()
        .map(|node| (node.source_key.as_str(), node))
        .collect();

    let mut proxies = Vec::with_capacity(existing.len() + selected_keys.len());
    let mut retained_keys: HashSet<String> = HashSet::new();
    let mut updated_count = 0usize;
    let mut removed_count = 0usize;

    for proxy in existing {
        if proxy.subscription_id.as_deref() != Some(subscription_id) {
            proxies.push(proxy.clone());
            continue;
        }
        let key = proxy
            .subscription_node_key
            .as_deref()
            .unwrap_or(proxy.name.as_str());
        if selected_keys.contains(key) {
            let mut updated = proxy.clone();
            if let Some(source) = fetched_by_key.get(key) {
                if update_proxy_connection_fields(&mut updated, source) {
                    updated_count += 1;
                }
            }
            retained_keys.insert(key.to_string());
            proxies.push(updated);
        } else {
            removed_count += 1;
        }
    }

    let mut added_count = 0usize;
    for node in fetched {
        if !selected_keys.contains(&node.source_key) || retained_keys.contains(&node.source_key) {
            continue;
        }
        proxies.push(node.clone().into_proxy_config(
            default_group_id.map(ToString::to_string),
            Some(subscription_id.to_string()),
        ));
        added_count += 1;
    }

    SubscriptionSelectionOutcome {
        proxies,
        added_count,
        updated_count,
        removed_count,
    }
}

/// Refreshes ONLY already-saved nodes that belong to `subscription_id`.
///
/// Unsaved nodes returned by the subscription are strictly ignored and never imported.
/// Saved nodes missing from the latest subscription are preserved (so active connection
/// bindings do not silently break) and reported in `missing_names`.
pub fn sync_saved_subscription_nodes(
    existing: &[ProxyConfig],
    subscription_id: &str,
    fetched: &[ParsedProxyNode],
) -> SubscriptionSyncOutcome {
    let fetched_by_key: HashMap<&str, &ParsedProxyNode> = fetched
        .iter()
        .map(|node| (node.source_key.as_str(), node))
        .collect();

    let mut proxies = Vec::with_capacity(existing.len());
    let mut matched_keys: HashSet<&str> = HashSet::new();
    let mut updated_count = 0usize;
    let mut unchanged_count = 0usize;
    let mut missing_names = Vec::new();

    for proxy in existing {
        if proxy.subscription_id.as_deref() != Some(subscription_id) {
            proxies.push(proxy.clone());
            continue;
        }
        let key = proxy
            .subscription_node_key
            .as_deref()
            .unwrap_or(proxy.name.as_str());
        let matched = fetched_by_key.get(key).copied().or_else(|| {
            // Fallback when the provider renamed a node in place: only accept a unique
            // protocol + host + port match so we never silently cross-wire nodes.
            let candidates: Vec<&ParsedProxyNode> = fetched
                .iter()
                .filter(|node| {
                    !matched_keys.contains(node.source_key.as_str())
                        && node.protocol == proxy.protocol
                        && node.host.eq_ignore_ascii_case(&proxy.host)
                        && node.port == proxy.port
                })
                .collect();
            (candidates.len() == 1).then(|| candidates[0])
        });

        let mut next = proxy.clone();
        if let Some(source) = matched {
            matched_keys.insert(source.source_key.as_str());
            if update_proxy_connection_fields(&mut next, source) {
                updated_count += 1;
            } else {
                unchanged_count += 1;
            }
        } else {
            missing_names.push(proxy.name.clone());
        }
        proxies.push(next);
    }

    let available_total = fetched.len();
    let skipped_unselected = available_total.saturating_sub(matched_keys.len());

    SubscriptionSyncOutcome {
        proxies,
        updated_count,
        unchanged_count,
        missing_names,
        available_total,
        skipped_unselected,
    }
}

/// Longest wait before a failed automatic update is retried; a shorter
/// configured interval wins.
pub const SUBSCRIPTION_AUTO_UPDATE_RETRY_SECS: i64 = 30 * 60;

/// Largest accepted auto-update interval: 30 days.
pub const SUBSCRIPTION_AUTO_UPDATE_MAX_HOURS: u32 = 720;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("auto-update interval must be a whole number of hours from 1 to 720")]
pub struct InvalidAutoUpdateInterval;

/// Reads the subscription dialog's interval field. Empty or `0` turns
/// automatic updates off.
pub fn parse_subscription_auto_update_hours(
    raw: &str,
) -> Result<Option<u32>, InvalidAutoUpdateInterval> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    match trimmed.parse::<u32>() {
        Ok(0) => Ok(None),
        Ok(hours) if hours <= SUBSCRIPTION_AUTO_UPDATE_MAX_HOURS => Ok(Some(hours)),
        _ => Err(InvalidAutoUpdateInterval),
    }
}

/// Whether `subscription` should be refreshed in the background at `now`
/// (Unix seconds).
///
/// `last_attempt` is the caller's record of the latest automatic attempt. It
/// keeps an update that failed, or that is still being saved, from starting
/// again on every check.
pub fn subscription_auto_update_due(
    subscription: &ProxySubscription,
    last_attempt: Option<i64>,
    now: i64,
) -> bool {
    let Some(hours) = subscription.auto_update_hours.filter(|hours| *hours > 0) else {
        return false;
    };
    let interval = i64::from(hours) * 3600;
    if subscription
        .last_updated_at
        .is_some_and(|updated| now.saturating_sub(updated) < interval)
    {
        return false;
    }
    last_attempt.is_none_or(|attempt| {
        now.saturating_sub(attempt) >= interval.min(SUBSCRIPTION_AUTO_UPDATE_RETRY_SECS)
    })
}

pub fn format_singbox_server_ports(raw: &str) -> Result<Vec<String>, ProxyNodeError> {
    let mut result = Vec::new();
    for segment in raw
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
    {
        let normalized = segment.replace('-', ":");
        if let Some((start_str, end_str)) = normalized.split_once(':') {
            let start = start_str.trim().parse::<u16>().map_err(|_| {
                ProxyNodeError::InvalidConfig(format!("invalid Hysteria2 port range '{segment}'"))
            })?;
            let end = end_str.trim().parse::<u16>().map_err(|_| {
                ProxyNodeError::InvalidConfig(format!("invalid Hysteria2 port range '{segment}'"))
            })?;
            if start == 0 || end == 0 || start > end {
                return Err(ProxyNodeError::InvalidConfig(format!(
                    "invalid Hysteria2 port range '{segment}'"
                )));
            }
            result.push(format!("{start}:{end}"));
        } else {
            let single = normalized.parse::<u16>().map_err(|_| {
                ProxyNodeError::InvalidConfig(format!("invalid Hysteria2 port '{segment}'"))
            })?;
            if single == 0 {
                return Err(ProxyNodeError::InvalidConfig(format!(
                    "invalid Hysteria2 port '{segment}'"
                )));
            }
            result.push(format!("{single}:{single}"));
        }
    }
    Ok(result)
}

/// Input descriptor for one sing-box node in a multiplexed batch latency probe.
#[derive(Clone)]
pub struct SingBoxBatchProbeNode<'a> {
    pub key: &'a str,
    pub protocol: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub password: Option<&'a str>,
    pub options: Option<&'a ProxyNodeOptions>,
}

/// Output of [`build_singbox_batch_probe_config_json`].
#[derive(Debug, Clone)]
pub struct SingBoxBatchProbeConfig {
    pub config_json: String,
    /// `(original_key, socks_username_and_outbound_tag)` for every valid node included in the config.
    pub routes: Vec<(String, String)>,
    /// `(original_key, error_message)` for nodes that failed validation and were excluded.
    pub invalid_nodes: Vec<(String, String)>,
}

/// Builds a loopback-only sing-box configuration JSON that multiplexes multiple
/// VLESS / Hysteria2 / Trojan outbounds behind one authenticated SOCKS5 inbound
/// routed by `auth_user`, allowing a single temporary sing-box process to probe
/// many nodes concurrently.
pub fn build_singbox_batch_probe_config_json(
    listen_port: u16,
    socks_password: &str,
    nodes: &[SingBoxBatchProbeNode<'_>],
) -> Result<SingBoxBatchProbeConfig, ProxyNodeError> {
    let mut users = Vec::new();
    let mut outbounds = Vec::new();
    let mut rules = Vec::new();
    let mut routes = Vec::new();
    let mut invalid_nodes = Vec::new();

    for (idx, node) in nodes.iter().enumerate() {
        let tag = format!("n{idx}");
        match build_singbox_outbound(
            &tag,
            node.protocol,
            node.host,
            node.port,
            node.password,
            node.options,
        ) {
            Ok(outbound) => {
                users.push(json!({
                    "username": tag,
                    "password": socks_password,
                }));
                outbounds.push(outbound);
                rules.push(json!({
                    "auth_user": [tag],
                    "outbound": tag,
                }));
                routes.push((node.key.to_string(), tag));
            }
            Err(error) => {
                invalid_nodes.push((node.key.to_string(), error.to_string()));
            }
        }
    }

    let Some((_, first_tag)) = routes.first() else {
        return Ok(SingBoxBatchProbeConfig {
            config_json: String::new(),
            routes,
            invalid_nodes,
        });
    };

    let config = json!({
        "log": {
            "level": "error"
        },
        "inbounds": [
            {
                "type": "socks",
                "tag": "probe-in",
                "listen": "127.0.0.1",
                "listen_port": listen_port,
                "users": users
            }
        ],
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": first_tag
        }
    });

    let config_json = serde_json::to_string(&config)
        .map_err(|error| ProxyNodeError::InvalidConfig(error.to_string()))?;

    Ok(SingBoxBatchProbeConfig {
        config_json,
        routes,
        invalid_nodes,
    })
}

/// Builds a minimal, loopback-only sing-box configuration JSON for a single
/// VLESS, Hysteria2, or Trojan proxy outbound behind an authenticated local SOCKS5 inbound.
pub fn build_singbox_config_json(
    listen_port: u16,
    socks_username: &str,
    socks_password: &str,
    protocol: &str,
    host: &str,
    port: u16,
    password: Option<&str>,
    options: Option<&ProxyNodeOptions>,
) -> Result<String, ProxyNodeError> {
    let outbound = build_singbox_outbound("proxy", protocol, host, port, password, options)?;

    let config = json!({
        "log": {
            "level": "error"
        },
        "inbounds": [
            {
                "type": "socks",
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "listen_port": listen_port,
                "users": [
                    {
                        "username": socks_username,
                        "password": socks_password
                    }
                ]
            }
        ],
        "outbounds": [outbound],
        "route": {
            "final": "proxy"
        }
    });

    serde_json::to_string(&config).map_err(|error| ProxyNodeError::InvalidConfig(error.to_string()))
}

fn build_singbox_outbound(
    tag: &str,
    protocol: &str,
    host: &str,
    port: u16,
    password: Option<&str>,
    options: Option<&ProxyNodeOptions>,
) -> Result<Value, ProxyNodeError> {
    let host = host.trim();
    if host.is_empty() {
        return Err(ProxyNodeError::InvalidConfig(
            "proxy server host is required".to_string(),
        ));
    }
    let secret = password
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            ProxyNodeError::InvalidConfig(match protocol {
                "vless" => "VLESS UUID is required".to_string(),
                "trojan" => "Trojan password is required".to_string(),
                _ => "Hysteria2 password is required".to_string(),
            })
        })?;
    let opts = options.cloned().unwrap_or_default();

    match protocol {
        "vless" => build_singbox_vless_outbound(tag, host, port, secret, &opts),
        "hysteria2" => build_singbox_hysteria2_outbound(tag, host, port, secret, &opts),
        "trojan" => build_singbox_trojan_outbound(tag, host, port, secret, &opts),
        other => Err(ProxyNodeError::InvalidConfig(format!(
            "protocol '{other}' does not use sing-box"
        ))),
    }
}

fn build_singbox_tls_object(
    host: &str,
    security: &str,
    opts: &ProxyNodeOptions,
    protocol_label: &str,
) -> Result<Option<Value>, ProxyNodeError> {
    if security != "tls" && security != "reality" {
        return Ok(None);
    }
    let mut tls = Map::new();
    tls.insert("enabled".to_string(), json!(true));
    let server_name = opts
        .sni
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or(host);
    tls.insert("server_name".to_string(), json!(server_name));
    if opts.insecure {
        tls.insert("insecure".to_string(), json!(true));
    }
    if !opts.alpn.is_empty() {
        tls.insert("alpn".to_string(), json!(opts.alpn));
    }
    let fingerprint = opts
        .fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .or_else(|| (security == "reality").then_some("chrome"));
    if let Some(fp) = fingerprint {
        tls.insert(
            "utls".to_string(),
            json!({
                "enabled": true,
                "fingerprint": fp
            }),
        );
    }
    if security == "reality" {
        let pbk = opts
            .reality_public_key
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                ProxyNodeError::InvalidConfig(format!(
                    "{protocol_label} Reality requires a public key (pbk)"
                ))
            })?;
        let mut reality = Map::new();
        reality.insert("enabled".to_string(), json!(true));
        reality.insert("public_key".to_string(), json!(pbk));
        if let Some(sid) = opts
            .reality_short_id
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            reality.insert("short_id".to_string(), json!(sid));
        }
        tls.insert("reality".to_string(), Value::Object(reality));
    }
    Ok(Some(Value::Object(tls)))
}

fn build_singbox_transport_object(
    opts: &ProxyNodeOptions,
    protocol_label: &str,
) -> Result<Option<Value>, ProxyNodeError> {
    let transport_kind = opts
        .transport
        .as_deref()
        .map(|value| value.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "tcp".to_string());
    match transport_kind.as_str() {
        "" | "tcp" | "raw" => Ok(None),
        "ws" => {
            let mut transport = Map::new();
            transport.insert("type".to_string(), json!("ws"));
            if let Some(path) = opts
                .transport_path
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                transport.insert("path".to_string(), json!(path));
            }
            if let Some(thost) = opts
                .transport_host
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                transport.insert("headers".to_string(), json!({ "Host": thost }));
            }
            Ok(Some(Value::Object(transport)))
        }
        "httpupgrade" => {
            let mut transport = Map::new();
            transport.insert("type".to_string(), json!("httpupgrade"));
            if let Some(path) = opts
                .transport_path
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                transport.insert("path".to_string(), json!(path));
            }
            if let Some(thost) = opts
                .transport_host
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                transport.insert("host".to_string(), json!(thost));
            }
            Ok(Some(Value::Object(transport)))
        }
        "grpc" => {
            let mut transport = Map::new();
            transport.insert("type".to_string(), json!("grpc"));
            if let Some(service_name) = opts
                .service_name
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                transport.insert("service_name".to_string(), json!(service_name));
            }
            Ok(Some(Value::Object(transport)))
        }
        "http" | "h2" => {
            let mut transport = Map::new();
            transport.insert("type".to_string(), json!("http"));
            if let Some(path) = opts
                .transport_path
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                transport.insert("path".to_string(), json!(path));
            }
            if let Some(thost) = opts
                .transport_host
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                transport.insert("host".to_string(), json!([thost]));
            }
            Ok(Some(Value::Object(transport)))
        }
        other => Err(ProxyNodeError::InvalidConfig(format!(
            "unsupported {protocol_label} transport '{other}'"
        ))),
    }
}

fn build_singbox_vless_outbound(
    tag: &str,
    host: &str,
    port: u16,
    uuid: &str,
    opts: &ProxyNodeOptions,
) -> Result<Value, ProxyNodeError> {
    if port == 0 {
        return Err(ProxyNodeError::InvalidConfig(
            "VLESS server port must be 1-65535".to_string(),
        ));
    }
    let mut outbound = Map::new();
    outbound.insert("type".to_string(), json!("vless"));
    outbound.insert("tag".to_string(), json!(tag));
    outbound.insert("server".to_string(), json!(host));
    outbound.insert("server_port".to_string(), json!(port));
    outbound.insert("uuid".to_string(), json!(uuid));

    if let Some(flow) = opts
        .flow
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        outbound.insert("flow".to_string(), json!(flow));
    }

    let security = opts
        .security
        .as_deref()
        .map(|value| value.trim().to_ascii_lowercase())
        .unwrap_or_else(|| {
            if opts.reality_public_key.is_some() {
                "reality".to_string()
            } else if opts.sni.is_some() {
                "tls".to_string()
            } else {
                "none".to_string()
            }
        });

    if let Some(tls) = build_singbox_tls_object(host, &security, opts, "VLESS")? {
        outbound.insert("tls".to_string(), tls);
    }
    if let Some(transport) = build_singbox_transport_object(opts, "VLESS")? {
        outbound.insert("transport".to_string(), transport);
    }

    Ok(Value::Object(outbound))
}

fn build_singbox_trojan_outbound(
    tag: &str,
    host: &str,
    port: u16,
    password: &str,
    opts: &ProxyNodeOptions,
) -> Result<Value, ProxyNodeError> {
    if port == 0 {
        return Err(ProxyNodeError::InvalidConfig(
            "Trojan server port must be 1-65535".to_string(),
        ));
    }
    let mut outbound = Map::new();
    outbound.insert("type".to_string(), json!("trojan"));
    outbound.insert("tag".to_string(), json!(tag));
    outbound.insert("server".to_string(), json!(host));
    outbound.insert("server_port".to_string(), json!(port));
    outbound.insert("password".to_string(), json!(password));

    let security = opts
        .security
        .as_deref()
        .map(|value| value.trim().to_ascii_lowercase())
        .unwrap_or_else(|| {
            if opts.reality_public_key.is_some() {
                "reality".to_string()
            } else {
                "tls".to_string()
            }
        });

    if let Some(tls) = build_singbox_tls_object(host, &security, opts, "Trojan")? {
        outbound.insert("tls".to_string(), tls);
    }
    if let Some(transport) = build_singbox_transport_object(opts, "Trojan")? {
        outbound.insert("transport".to_string(), transport);
    }

    Ok(Value::Object(outbound))
}

fn build_singbox_hysteria2_outbound(
    tag: &str,
    host: &str,
    port: u16,
    password: &str,
    opts: &ProxyNodeOptions,
) -> Result<Value, ProxyNodeError> {
    let mut outbound = Map::new();
    outbound.insert("type".to_string(), json!("hysteria2"));
    outbound.insert("tag".to_string(), json!(tag));
    outbound.insert("server".to_string(), json!(host));

    let server_ports = opts
        .ports
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(format_singbox_server_ports)
        .transpose()?;

    if let Some(ports) = server_ports.filter(|list| !list.is_empty()) {
        outbound.insert("server_ports".to_string(), json!(ports));
    } else {
        if port == 0 {
            return Err(ProxyNodeError::InvalidConfig(
                "Hysteria2 server port must be 1-65535".to_string(),
            ));
        }
        outbound.insert("server_port".to_string(), json!(port));
    }

    outbound.insert("password".to_string(), json!(password));
    if let Some(up) = opts.up_mbps.filter(|v| *v > 0) {
        outbound.insert("up_mbps".to_string(), json!(up));
    }
    if let Some(down) = opts.down_mbps.filter(|v| *v > 0) {
        outbound.insert("down_mbps".to_string(), json!(down));
    }

    if let Some(obfs_type) = opts
        .obfs_type
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty() && !v.eq_ignore_ascii_case("none"))
    {
        let obfs_password = opts
            .obfs_password
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                ProxyNodeError::InvalidConfig(
                    "Hysteria2 obfs password is required when obfs is enabled".to_string(),
                )
            })?;
        outbound.insert(
            "obfs".to_string(),
            json!({
                "type": obfs_type,
                "password": obfs_password
            }),
        );
    }

    let mut tls = Map::new();
    tls.insert("enabled".to_string(), json!(true));
    let server_name = opts
        .sni
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or(host);
    tls.insert("server_name".to_string(), json!(server_name));
    if opts.insecure {
        tls.insert("insecure".to_string(), json!(true));
    }
    if !opts.alpn.is_empty() {
        tls.insert("alpn".to_string(), json!(opts.alpn));
    }
    outbound.insert("tls".to_string(), Value::Object(tls));

    Ok(Value::Object(outbound))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use base64::Engine as _;

    use crate::proxy_nodes::{
        InvalidAutoUpdateInterval, SUBSCRIPTION_AUTO_UPDATE_RETRY_SECS, SingBoxBatchProbeNode,
        apply_subscription_selection, build_singbox_batch_probe_config_json,
        build_singbox_config_json, format_proxy_uri, parse_proxy_uri,
        parse_subscription_auto_update_hours, parse_subscription_content,
        subscription_auto_update_due, sync_saved_subscription_nodes,
    };
    use crate::{ProxyConfig, ProxyNodeOptions, ProxySubscription};

    #[test]
    fn parses_vless_reality_vision_uri_and_generates_valid_singbox_config() {
        let uri = "vless://11111111-2222-3333-4444-555555555555@jp.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=public-key-value&sid=abcd1234&type=tcp#Tokyo%20Reality";
        let node = parse_proxy_uri(uri).unwrap();
        assert_eq!(node.protocol, "vless");
        assert_eq!(node.name, "Tokyo Reality");
        assert_eq!(node.host, "jp.example.com");
        assert_eq!(node.port, 443);
        assert_eq!(
            node.password.as_deref(),
            Some("11111111-2222-3333-4444-555555555555")
        );
        let opts = node.node_options.as_ref().unwrap();
        assert_eq!(opts.security.as_deref(), Some("reality"));
        assert_eq!(opts.flow.as_deref(), Some("xtls-rprx-vision"));
        assert_eq!(opts.sni.as_deref(), Some("www.microsoft.com"));
        assert_eq!(opts.fingerprint.as_deref(), Some("chrome"));
        assert_eq!(opts.reality_public_key.as_deref(), Some("public-key-value"));
        assert_eq!(opts.reality_short_id.as_deref(), Some("abcd1234"));

        let cfg = build_singbox_config_json(
            18080,
            "u",
            "p",
            &node.protocol,
            &node.host,
            node.port,
            node.password.as_deref(),
            node.node_options.as_ref(),
        )
        .unwrap();
        let json: serde_json::Value = serde_json::from_str(&cfg).unwrap();
        assert_eq!(json["inbounds"][0]["listen_port"], 18080);
        assert_eq!(json["outbounds"][0]["type"], "vless");
        assert_eq!(json["outbounds"][0]["flow"], "xtls-rprx-vision");
        assert_eq!(json["outbounds"][0]["tls"]["reality"]["enabled"], true);
        assert_eq!(
            json["outbounds"][0]["tls"]["reality"]["public_key"],
            "public-key-value"
        );
        assert_eq!(json["outbounds"][0]["tls"]["utls"]["fingerprint"], "chrome");

        let proxy = node.into_proxy_config(None, None);
        let roundtrip = parse_proxy_uri(&format_proxy_uri(&proxy).unwrap()).unwrap();
        assert_eq!(roundtrip.host, proxy.host);
        assert_eq!(roundtrip.port, proxy.port);
        assert_eq!(roundtrip.password, proxy.password);
        assert_eq!(
            roundtrip.node_options.as_ref().unwrap().reality_public_key,
            proxy.node_options.as_ref().unwrap().reality_public_key
        );
    }

    #[test]
    fn parses_hysteria2_uri_with_salamander_and_port_hopping() {
        let uri = "hy2://my-secret-pass@hk.example.com:8443?sni=cdn.example.com&insecure=1&obfs=salamander&obfs-password=obfs-secret&mport=20000-30000,40000#HK%20Hy2";
        let node = parse_proxy_uri(uri).unwrap();
        assert_eq!(node.protocol, "hysteria2");
        assert_eq!(node.name, "HK Hy2");
        assert_eq!(node.password.as_deref(), Some("my-secret-pass"));
        let opts = node.node_options.as_ref().unwrap();
        assert!(opts.insecure);
        assert_eq!(opts.obfs_type.as_deref(), Some("salamander"));
        assert_eq!(opts.obfs_password.as_deref(), Some("obfs-secret"));
        assert_eq!(opts.ports.as_deref(), Some("20000-30000,40000"));

        let cfg = build_singbox_config_json(
            18081,
            "u",
            "p",
            &node.protocol,
            &node.host,
            node.port,
            node.password.as_deref(),
            node.node_options.as_ref(),
        )
        .unwrap();
        let json: serde_json::Value = serde_json::from_str(&cfg).unwrap();
        assert_eq!(json["outbounds"][0]["type"], "hysteria2");
        assert_eq!(
            json["outbounds"][0]["server_ports"],
            serde_json::json!(["20000:30000", "40000:40000"])
        );
        assert_eq!(json["outbounds"][0]["obfs"]["type"], "salamander");
        assert_eq!(json["outbounds"][0]["tls"]["insecure"], true);
    }

    #[test]
    fn parses_trojan_uri_and_batch_probe_config() {
        let uri = "trojan://secret-trojan@tr.example.com:443?security=tls&sni=cdn.example.com&fp=chrome&allowInsecure=1&type=ws&path=%2Ftr&host=ws.example.com#SG%20Trojan";
        let node = parse_proxy_uri(uri).unwrap();
        assert_eq!(node.protocol, "trojan");
        assert_eq!(node.name, "SG Trojan");
        assert_eq!(node.host, "tr.example.com");
        assert_eq!(node.port, 443);
        assert_eq!(node.password.as_deref(), Some("secret-trojan"));
        let opts = node.node_options.as_ref().unwrap();
        assert_eq!(opts.security.as_deref(), Some("tls"));
        assert_eq!(opts.sni.as_deref(), Some("cdn.example.com"));
        assert!(opts.insecure);
        assert_eq!(opts.transport.as_deref(), Some("ws"));
        assert_eq!(opts.transport_path.as_deref(), Some("/tr"));
        assert_eq!(opts.transport_host.as_deref(), Some("ws.example.com"));

        let cfg = build_singbox_config_json(
            18082,
            "u",
            "p",
            &node.protocol,
            &node.host,
            node.port,
            node.password.as_deref(),
            node.node_options.as_ref(),
        )
        .unwrap();
        let json: serde_json::Value = serde_json::from_str(&cfg).unwrap();
        assert_eq!(json["outbounds"][0]["type"], "trojan");
        assert_eq!(json["outbounds"][0]["password"], "secret-trojan");
        assert_eq!(json["outbounds"][0]["tls"]["insecure"], true);
        assert_eq!(json["outbounds"][0]["transport"]["type"], "ws");

        let proxy = node.clone().into_proxy_config(None, None);
        let roundtrip = parse_proxy_uri(&format_proxy_uri(&proxy).unwrap()).unwrap();
        assert_eq!(roundtrip.protocol, "trojan");
        assert_eq!(roundtrip.password, proxy.password);
        assert_eq!(
            roundtrip.node_options.as_ref().unwrap().transport_path,
            proxy.node_options.as_ref().unwrap().transport_path
        );

        let batch = build_singbox_batch_probe_config_json(
            18090,
            "batch-pass",
            &[
                SingBoxBatchProbeNode {
                    key: "valid-trojan",
                    protocol: "trojan",
                    host: "tr.example.com",
                    port: 443,
                    password: Some("secret-trojan"),
                    options: node.node_options.as_ref(),
                },
                SingBoxBatchProbeNode {
                    key: "invalid-vless",
                    protocol: "vless",
                    host: "bad.example.com",
                    port: 443,
                    password: None,
                    options: None,
                },
            ],
        )
        .unwrap();
        assert_eq!(batch.routes.len(), 1);
        assert_eq!(batch.routes[0].0, "valid-trojan");
        assert_eq!(batch.invalid_nodes.len(), 1);
        assert_eq!(batch.invalid_nodes[0].0, "invalid-vless");
        let bjson: serde_json::Value = serde_json::from_str(&batch.config_json).unwrap();
        assert_eq!(
            bjson["route"]["rules"][0]["auth_user"][0],
            batch.routes[0].1
        );
        assert_eq!(bjson["route"]["rules"][0]["outbound"], batch.routes[0].1);
    }

    #[test]
    fn parses_base64_clash_yaml_and_singbox_subscriptions() {
        let lines = "\
vless://11111111-1111-1111-1111-111111111111@a.example.com:443?security=tls&sni=a.example.com&type=ws&path=%2Fws#NodeA
hy2://secret-b@b.example.com:443?sni=b.example.com#NodeB
trojan://secret-c@c.example.com:443?sni=c.example.com#NodeC
vmess://ignored";
        let b64 = base64::engine::general_purpose::STANDARD.encode(lines);
        let parsed = parse_subscription_content(&b64).unwrap();
        assert_eq!(parsed.nodes.len(), 3);
        assert_eq!(parsed.nodes[2].protocol, "trojan");
        assert_eq!(parsed.skipped_unsupported, 1);

        let yaml = r#"
proxies:
  - name: "Tokyo VLESS"
    type: vless
    server: tokyo.example.com
    port: 443
    uuid: 22222222-2222-2222-2222-222222222222
    tls: true
    servername: www.bing.com
    client-fingerprint: chrome
    flow: xtls-rprx-vision
    reality-opts:
      public-key: pbk-tokyo
      short-id: 1a2b
  - { name: "SG Hy2", type: hysteria2, server: sg.example.com, port: 8443, password: "hy2-pass", sni: "sg.example.com", skip-cert-verify: true, obfs: salamander, obfs-password: "s-pw" }
  - { name: "TW Trojan", type: trojan, server: tw.example.com, port: 443, password: "tr-pw", sni: "tw.example.com", skip-cert-verify: true }
  - name: "Ignored SS"
    type: ss
    server: ss.example.com
    port: 8388
proxy-groups:
  - name: Proxy
"#;
        let parsed_yaml = parse_subscription_content(yaml).unwrap();
        assert_eq!(parsed_yaml.nodes.len(), 3);
        assert_eq!(parsed_yaml.skipped_unsupported, 1);
        assert_eq!(parsed_yaml.nodes[0].protocol, "vless");
        assert_eq!(
            parsed_yaml.nodes[0]
                .node_options
                .as_ref()
                .unwrap()
                .reality_public_key
                .as_deref(),
            Some("pbk-tokyo")
        );
        assert_eq!(parsed_yaml.nodes[1].protocol, "hysteria2");
        assert_eq!(
            parsed_yaml.nodes[1]
                .node_options
                .as_ref()
                .unwrap()
                .obfs_password
                .as_deref(),
            Some("s-pw")
        );
        assert_eq!(parsed_yaml.nodes[2].protocol, "trojan");
        assert_eq!(parsed_yaml.nodes[2].password.as_deref(), Some("tr-pw"));

        let sb = r#"{
            "outbounds": [
                { "type": "direct", "tag": "direct" },
                { "type": "hysteria2", "tag": "US Hy2", "server": "us.example.com", "server_port": 443, "password": "pw", "tls": { "enabled": true, "server_name": "us.example.com" } },
                { "type": "trojan", "tag": "JP Trojan", "server": "jp.example.com", "server_port": 443, "password": "tpw", "tls": { "enabled": true, "server_name": "jp.example.com" } }
            ]
        }"#;
        let parsed_sb = parse_subscription_content(sb).unwrap();
        assert_eq!(parsed_sb.nodes.len(), 2);
        assert_eq!(parsed_sb.nodes[0].name, "US Hy2");
        assert_eq!(parsed_sb.nodes[1].protocol, "trojan");
        assert_eq!(parsed_sb.nodes[1].name, "JP Trojan");
    }

    #[test]
    fn selective_save_and_strict_sync_never_imports_unselected_nodes() {
        let initial_sub = "\
vless://uuid-1@node1.example.com:443?security=tls&sni=node1.example.com#Japan-01
hy2://pass-2@node2.example.com:443?sni=node2.example.com#HongKong-02
hy2://pass-3@node3.example.com:443?sni=node3.example.com#US-03";
        let fetched1 = parse_subscription_content(initial_sub).unwrap();

        let manual = ProxyConfig {
            id: "manual-socks".to_string(),
            name: "Local SOCKS".to_string(),
            protocol: "socks5".to_string(),
            host: "127.0.0.1".to_string(),
            port: 1080,
            ..ProxyConfig::default()
        };

        // User selects ONLY Japan-01 out of 3 nodes.
        let selected: HashSet<String> = ["Japan-01".to_string()].into_iter().collect();
        let after_select = apply_subscription_selection(
            &[manual.clone()],
            "sub-1",
            Some("grp-1"),
            &fetched1.nodes,
            &selected,
        );
        assert_eq!(after_select.added_count, 1);
        assert_eq!(after_select.proxies.len(), 2);
        let saved_jp_id = after_select.proxies[1].id.clone();

        // User renames their saved node locally.
        let mut saved_list = after_select.proxies;
        saved_list[1].name = "My SSH Tokyo".to_string();
        saved_list[1].subscription_custom_name = Some(true);

        // Next subscription update rotates Japan-01 IP/UUID and adds a brand-new node EU-04.
        let updated_sub = "\
vless://uuid-1-rotated@new-jp.example.com:8443?security=tls&sni=new-jp.example.com#Japan-01
hy2://pass-2@node2.example.com:443?sni=node2.example.com#HongKong-02
hy2://pass-3@node3.example.com:443?sni=node3.example.com#US-03
hy2://pass-4@node4.example.com:443?sni=node4.example.com#EU-04";
        let fetched2 = parse_subscription_content(updated_sub).unwrap();

        let synced = sync_saved_subscription_nodes(&saved_list, "sub-1", &fetched2.nodes);
        // Critical guarantee: still only 2 proxies (manual + Japan-01); unsaved nodes are NOT pulled in!
        assert_eq!(synced.proxies.len(), 2);
        assert_eq!(synced.updated_count, 1);
        assert_eq!(synced.skipped_unselected, 3);
        assert!(synced.missing_names.is_empty());

        let updated_jp = &synced.proxies[1];
        assert_eq!(updated_jp.id, saved_jp_id); // SSH bindings preserved!
        assert_eq!(updated_jp.name, "My SSH Tokyo"); // Custom name preserved!
        assert_eq!(updated_jp.group_id.as_deref(), Some("grp-1")); // Group preserved!
        assert_eq!(updated_jp.host, "new-jp.example.com");
        assert_eq!(updated_jp.port, 8443);
        assert_eq!(updated_jp.password.as_deref(), Some("uuid-1-rotated"));
    }

    #[test]
    fn debug_output_redacts_secrets_in_node_options_and_subscriptions() {
        let secret = "super-secret-subscription-token-999";
        let sub = ProxySubscription {
            id: "sub-1".to_string(),
            name: "Airport".to_string(),
            url: format!("https://sub.example.com/api?token={secret}").into(),
            ..ProxySubscription::default()
        };
        let opts = ProxyNodeOptions {
            obfs_password: Some(secret.to_string().into()),
            reality_public_key: Some(secret.to_string()),
            ..ProxyNodeOptions::default()
        };
        assert!(!format!("{sub:?}").contains(secret));
        assert!(!format!("{opts:?}").contains(secret));
    }

    fn auto_updating(hours: Option<u32>, last_updated_at: Option<i64>) -> ProxySubscription {
        ProxySubscription {
            id: "sub-auto".to_string(),
            name: "Auto".to_string(),
            auto_update_hours: hours,
            last_updated_at,
            ..ProxySubscription::default()
        }
    }

    #[test]
    fn subscriptions_without_an_interval_never_update_automatically() {
        let now = 10_000_000;
        assert!(!subscription_auto_update_due(&auto_updating(None, None), None, now));
        assert!(!subscription_auto_update_due(&auto_updating(Some(0), None), None, now));
    }

    #[test]
    fn auto_update_waits_for_the_interval_since_the_last_success() {
        let now = 10_000_000;
        let hour = 3600;
        let fresh = auto_updating(Some(6), Some(now - 5 * hour));
        assert!(!subscription_auto_update_due(&fresh, None, now));
        let stale = auto_updating(Some(6), Some(now - 6 * hour));
        assert!(subscription_auto_update_due(&stale, None, now));
        let never_updated = auto_updating(Some(6), None);
        assert!(subscription_auto_update_due(&never_updated, None, now));
    }

    #[test]
    fn a_failed_auto_update_is_retried_after_the_shorter_of_interval_and_retry_window() {
        let now = 10_000_000;
        let hour = 3600;
        let daily = auto_updating(Some(24), Some(now - 30 * hour));
        let just_failed = now - SUBSCRIPTION_AUTO_UPDATE_RETRY_SECS + 1;
        assert!(!subscription_auto_update_due(&daily, Some(just_failed), now));
        let failed_a_while_ago = now - SUBSCRIPTION_AUTO_UPDATE_RETRY_SECS;
        assert!(subscription_auto_update_due(&daily, Some(failed_a_while_ago), now));

        // An attempt that succeeded moves last_updated_at, which gates on its own.
        let just_succeeded = auto_updating(Some(1), Some(now - 60));
        assert!(!subscription_auto_update_due(&just_succeeded, Some(now - 60), now));
    }

    #[test]
    fn auto_update_interval_accepts_empty_zero_and_whole_hours_only() {
        assert_eq!(parse_subscription_auto_update_hours(""), Ok(None));
        assert_eq!(parse_subscription_auto_update_hours("  "), Ok(None));
        assert_eq!(parse_subscription_auto_update_hours("0"), Ok(None));
        assert_eq!(parse_subscription_auto_update_hours(" 12 "), Ok(Some(12)));
        assert_eq!(parse_subscription_auto_update_hours("720"), Ok(Some(720)));
        for invalid in ["721", "-1", "1.5", "abc", "99999999999"] {
            assert_eq!(
                parse_subscription_auto_update_hours(invalid),
                Err(InvalidAutoUpdateInterval),
                "{invalid}"
            );
        }
    }

    #[test]
    fn subscriptions_saved_before_auto_update_still_load() {
        let legacy = serde_json::json!({
            "id": "sub-1",
            "name": "Airport",
            "url": "enc:v1:payload",
            "last_updated_at": 1_700_000_000,
            "last_fetched_count": 3
        });
        let loaded: ProxySubscription = serde_json::from_value(legacy).unwrap();
        assert_eq!(loaded.auto_update_hours, None);
        assert_eq!(loaded.last_update_error, None);
        assert_eq!(loaded.last_fetched_count, 3);

        let written = serde_json::to_value(&loaded).unwrap();
        assert!(written.get("auto_update_hours").is_none());
        assert!(written.get("last_update_error").is_none());

        let configured = ProxySubscription {
            auto_update_hours: Some(12),
            last_update_error: Some("failed to connect to sub.example.com".to_string()),
            ..loaded
        };
        let round_trip: ProxySubscription =
            serde_json::from_value(serde_json::to_value(&configured).unwrap()).unwrap();
        assert_eq!(round_trip, configured);
    }
}
