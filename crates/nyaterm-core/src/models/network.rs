use serde::{Deserialize, Serialize};

use crate::SecretString;

use super::{
    default_proxy_host, default_proxy_port, default_proxy_protocol, default_true,
    default_tunnel_target_host, default_tunnel_type, uuid_v4,
};

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ConnectionNetwork {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_jump_id: Option<String>,
    /// OpenSSH lookup identity used instead of the network destination.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key_alias: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunnelConfig {
    #[serde(default = "uuid_v4")]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_tunnel_type")]
    pub tunnel_type: String,
    #[serde(default)]
    pub connection_id: Option<String>,
    #[serde(default)]
    pub listen_port: u16,
    #[serde(default = "default_tunnel_target_host")]
    pub target_host: String,
    #[serde(default)]
    pub target_port: u16,
    #[serde(default)]
    pub is_open: bool,
    #[serde(default)]
    pub auto_open: bool,
    #[serde(default = "default_true")]
    pub bind_localhost: bool,
    #[serde(default)]
    pub group_id: Option<String>,
}

impl Default for TunnelConfig {
    fn default() -> Self {
        Self {
            id: uuid_v4(),
            name: String::new(),
            tunnel_type: default_tunnel_type(),
            connection_id: None,
            listen_port: 0,
            target_host: default_tunnel_target_host(),
            target_port: 0,
            is_open: false,
            auto_open: false,
            bind_localhost: true,
            group_id: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunnelGroup {
    #[serde(default = "uuid_v4")]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub sort_order: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct TunnelsConfig {
    #[serde(default)]
    pub tunnels: Vec<TunnelConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct TunnelGroupsConfig {
    #[serde(default)]
    pub groups: Vec<TunnelGroup>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ProxyNodeOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub insecure: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alpn: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_short_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_password: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_mbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down_mbps: Option<u32>,
}

impl ProxyNodeOptions {
    pub fn is_empty(&self) -> bool {
        self.sni.is_none()
            && !self.insecure
            && self.alpn.is_empty()
            && self.fingerprint.is_none()
            && self.security.is_none()
            && self.flow.is_none()
            && self.encryption.is_none()
            && self.transport.is_none()
            && self.transport_path.is_none()
            && self.transport_host.is_none()
            && self.service_name.is_none()
            && self.reality_public_key.is_none()
            && self.reality_short_id.is_none()
            && self.obfs_type.is_none()
            && self.obfs_password.is_none()
            && self.ports.is_none()
            && self.pin_sha256.is_none()
            && self.up_mbps.is_none()
            && self.down_mbps.is_none()
    }
}

impl std::fmt::Debug for ProxyNodeOptions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProxyNodeOptions")
            .field("sni", &self.sni)
            .field("insecure", &self.insecure)
            .field("alpn", &self.alpn)
            .field("fingerprint", &self.fingerprint)
            .field("security", &self.security)
            .field("flow", &self.flow)
            .field("encryption", &self.encryption)
            .field("transport", &self.transport)
            .field("transport_path", &self.transport_path)
            .field("transport_host", &self.transport_host)
            .field("service_name", &self.service_name)
            .field(
                "reality_public_key",
                &self.reality_public_key.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "reality_short_id",
                &self.reality_short_id.as_ref().map(|_| "<redacted>"),
            )
            .field("obfs_type", &self.obfs_type)
            .field(
                "obfs_password",
                &self.obfs_password.as_ref().map(|_| "<redacted>"),
            )
            .field("ports", &self.ports)
            .field("pin_sha256", &self.pin_sha256)
            .field("up_mbps", &self.up_mbps)
            .field("down_mbps", &self.down_mbps)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyConfig {
    #[serde(default = "uuid_v4")]
    pub id: String,
    pub name: String,
    #[serde(default = "default_proxy_protocol")]
    pub protocol: String,
    #[serde(default = "default_proxy_host")]
    pub host: String,
    #[serde(default = "default_proxy_port")]
    pub port: u16,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<SecretString>,
    #[serde(default)]
    pub password_id: Option<String>,
    #[serde(default)]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_options: Option<ProxyNodeOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_node_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_custom_name: Option<bool>,
}

impl ProxyConfig {
    pub fn is_singbox_protocol(&self) -> bool {
        is_singbox_protocol(&self.protocol)
    }
}

/// Protocols dialed by the sing-box helper. Unlike SOCKS and HTTP proxies they
/// need the credential and transport options stored with the address.
pub fn is_singbox_protocol(protocol: &str) -> bool {
    matches!(protocol, "vless" | "hysteria2" | "trojan")
}

impl std::fmt::Debug for ProxyConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProxyConfig")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("protocol", &self.protocol)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("command", &self.command.as_ref().map(|_| "<redacted>"))
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("password_id", &self.password_id)
            .field("group_id", &self.group_id)
            .field("node_options", &self.node_options)
            .field("subscription_id", &self.subscription_id)
            .field("subscription_node_key", &self.subscription_node_key)
            .field("subscription_custom_name", &self.subscription_custom_name)
            .finish()
    }
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            id: uuid_v4(),
            name: String::new(),
            protocol: default_proxy_protocol(),
            host: default_proxy_host(),
            port: default_proxy_port(),
            command: None,
            username: None,
            password: None,
            password_id: None,
            group_id: None,
            node_options: None,
            subscription_id: None,
            subscription_node_key: None,
            subscription_custom_name: None,
        }
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxySubscription {
    #[serde(default = "uuid_v4")]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub url: SecretString,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_updated_at: Option<i64>,
    #[serde(default)]
    pub last_fetched_count: usize,
    /// Hours between background refreshes of the saved nodes; `None` keeps the
    /// subscription manual. A refresh never imports nodes the user did not pick.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_update_hours: Option<u32>,
    /// Why the most recent update failed, cleared by the next success. Stored
    /// with the subscription so every window, and the next launch, can show it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_update_error: Option<String>,
}

impl std::fmt::Debug for ProxySubscription {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProxySubscription")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("url", &"<redacted>")
            .field("group_id", &self.group_id)
            .field("last_updated_at", &self.last_updated_at)
            .field("last_fetched_count", &self.last_fetched_count)
            .field("auto_update_hours", &self.auto_update_hours)
            .field("last_update_error", &self.last_update_error)
            .finish()
    }
}

impl Default for ProxySubscription {
    fn default() -> Self {
        Self {
            id: uuid_v4(),
            name: String::new(),
            url: SecretString::default(),
            group_id: None,
            last_updated_at: None,
            last_fetched_count: 0,
            auto_update_hours: None,
            last_update_error: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ProxySubscriptionsConfig {
    #[serde(default)]
    pub subscriptions: Vec<ProxySubscription>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyGroup {
    #[serde(default = "uuid_v4")]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub sort_order: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ProxyGroupsConfig {
    #[serde(default)]
    pub groups: Vec<ProxyGroup>,
}
