use nyaterm_core::models::network::TunnelConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkTab {
    Tunnels,
    Proxies,
}

impl NetworkTab {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Tunnels => "Tunnels",
            Self::Proxies => "Proxies",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NetworkGroupEditorState {
    pub(crate) tab: NetworkTab,
    pub(crate) id: Option<String>,
    pub(crate) name: String,
    pub(crate) error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkTunnelEditorField {
    Name,
    ListenPort,
    TargetHost,
    TargetPort,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NetworkTunnelEditorState {
    pub(crate) is_copy: bool,
    pub(crate) id: Option<String>,
    pub(crate) is_open: bool,
    pub(crate) name: String,
    pub(crate) tunnel_type: String,
    pub(crate) connection_id: Option<String>,
    pub(crate) listen_port: String,
    pub(crate) target_host: String,
    pub(crate) target_port: String,
    pub(crate) auto_open: bool,
    pub(crate) bind_localhost: bool,
    pub(crate) group_id: Option<String>,
    pub(crate) focused_field: NetworkTunnelEditorField,
    pub(crate) error: Option<String>,
}

impl NetworkTunnelEditorState {
    pub(crate) fn from_tunnel(tunnel: TunnelConfig, id: Option<String>) -> Self {
        Self {
            is_copy: false,
            id,
            is_open: tunnel.is_open,
            name: tunnel.name,
            tunnel_type: match tunnel.tunnel_type.as_str() {
                "remote" | "dynamic" => tunnel.tunnel_type,
                _ => "local".to_string(),
            },
            connection_id: tunnel.connection_id,
            listen_port: if tunnel.listen_port == 0 {
                String::new()
            } else {
                tunnel.listen_port.to_string()
            },
            target_host: if tunnel.target_host.trim().is_empty() {
                "127.0.0.1".to_string()
            } else {
                tunnel.target_host
            },
            target_port: if tunnel.target_port == 0 {
                String::new()
            } else {
                tunnel.target_port.to_string()
            },
            auto_open: tunnel.auto_open,
            bind_localhost: tunnel.bind_localhost,
            group_id: tunnel.group_id,
            focused_field: NetworkTunnelEditorField::Name,
            error: None,
        }
    }

    pub(crate) fn for_copy(tunnel: TunnelConfig) -> Self {
        let mut editor = Self::from_tunnel(tunnel, None);
        editor.is_copy = true;
        editor.name = format!("{} (copy)", editor.name);
        // A copy is an independent draft, even when its source is running.
        editor.is_open = false;
        editor.auto_open = false;
        editor
    }

    pub(crate) fn is_dynamic(&self) -> bool {
        self.tunnel_type == "dynamic"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum NetworkProxyEditorField {
    #[default]
    Name,
    Host,
    Port,
    Command,
    Username,
    Password,
    ImportUri,
    Sni,
    Fingerprint,
    Flow,
    TransportPath,
    TransportHost,
    ServiceName,
    RealityPublicKey,
    RealityShortId,
    ObfsPassword,
    Ports,
}

#[derive(Clone, PartialEq, Eq, Default)]
pub(crate) struct NetworkProxyEditorState {
    pub(crate) id: Option<String>,
    pub(crate) name: String,
    pub(crate) original_name: String,
    pub(crate) protocol: String,
    pub(crate) host: String,
    pub(crate) port: String,
    pub(crate) command: String,
    pub(crate) username: String,
    pub(crate) password: nyaterm_core::SecretString,
    pub(crate) existing_password: Option<nyaterm_core::SecretString>,
    pub(crate) password_id: Option<String>,
    pub(crate) group_id: Option<String>,
    pub(crate) import_uri: nyaterm_core::SecretString,
    pub(crate) sni: String,
    pub(crate) insecure: bool,
    pub(crate) fingerprint: String,
    pub(crate) security: String,
    pub(crate) flow: String,
    pub(crate) transport: String,
    pub(crate) transport_path: String,
    pub(crate) transport_host: String,
    pub(crate) service_name: String,
    pub(crate) reality_public_key: String,
    pub(crate) reality_short_id: String,
    pub(crate) obfs_type: String,
    pub(crate) obfs_password: nyaterm_core::SecretString,
    pub(crate) existing_obfs_password: Option<nyaterm_core::SecretString>,
    pub(crate) ports: String,
    pub(crate) alpn: Vec<String>,
    pub(crate) pin_sha256: Option<String>,
    pub(crate) up_mbps: Option<u32>,
    pub(crate) down_mbps: Option<u32>,
    pub(crate) subscription_id: Option<String>,
    pub(crate) subscription_node_key: Option<String>,
    pub(crate) subscription_custom_name: Option<bool>,
    pub(crate) focused_field: NetworkProxyEditorField,
    pub(crate) error: Option<String>,
}

impl std::fmt::Debug for NetworkProxyEditorState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NetworkProxyEditorState")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("protocol", &self.protocol)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("command", &"<redacted>")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("existing_password", &"<redacted>")
            .field("import_uri", &"<redacted>")
            .field("obfs_password", &"<redacted>")
            .field("existing_obfs_password", &"<redacted>")
            .field("reality_public_key", &"<redacted>")
            .field("reality_short_id", &"<redacted>")
            .field("password_id", &self.password_id)
            .field("group_id", &self.group_id)
            .field("sni", &self.sni)
            .field("insecure", &self.insecure)
            .field("security", &self.security)
            .field("transport", &self.transport)
            .field("subscription_id", &self.subscription_id)
            .field("focused_field", &self.focused_field)
            .field("error", &self.error)
            .finish()
    }
}

impl NetworkProxyEditorState {
    pub(crate) fn is_proxy_command(&self) -> bool {
        self.protocol == "proxycommand"
    }

    pub(crate) fn is_vless(&self) -> bool {
        self.protocol == "vless"
    }

    pub(crate) fn is_hysteria2(&self) -> bool {
        self.protocol == "hysteria2"
    }

    pub(crate) fn is_trojan(&self) -> bool {
        self.protocol == "trojan"
    }

    pub(crate) fn is_singbox_node(&self) -> bool {
        self.is_vless() || self.is_hysteria2() || self.is_trojan()
    }

    pub(crate) fn build_node_options(&self) -> Option<nyaterm_core::ProxyNodeOptions> {
        if !self.is_singbox_node() {
            return None;
        }
        let non_empty = |value: &str| {
            let trimmed = value.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        };
        let is_tls_transport_node = self.is_vless() || self.is_trojan();
        let obfs_type = non_empty(&self.obfs_type).filter(|v| v != "none");
        let obfs_password = if obfs_type.is_some() {
            if !self.obfs_password.is_empty() {
                Some(self.obfs_password.clone())
            } else {
                self.existing_obfs_password.clone()
            }
        } else {
            None
        };
        let options = nyaterm_core::ProxyNodeOptions {
            sni: non_empty(&self.sni),
            insecure: self.insecure,
            alpn: self.alpn.clone(),
            fingerprint: if is_tls_transport_node {
                non_empty(&self.fingerprint)
            } else {
                None
            },
            security: if is_tls_transport_node {
                non_empty(&self.security).or_else(|| Some("tls".to_string()))
            } else {
                None
            },
            flow: if self.is_vless() {
                non_empty(&self.flow)
            } else {
                None
            },
            encryption: if self.is_vless() {
                Some("none".to_string())
            } else {
                None
            },
            transport: if is_tls_transport_node {
                non_empty(&self.transport).or_else(|| Some("tcp".to_string()))
            } else {
                None
            },
            transport_path: if is_tls_transport_node {
                non_empty(&self.transport_path)
            } else {
                None
            },
            transport_host: if is_tls_transport_node {
                non_empty(&self.transport_host)
            } else {
                None
            },
            service_name: if is_tls_transport_node {
                non_empty(&self.service_name)
            } else {
                None
            },
            reality_public_key: if is_tls_transport_node && self.security == "reality" {
                non_empty(&self.reality_public_key)
            } else {
                None
            },
            reality_short_id: if is_tls_transport_node && self.security == "reality" {
                non_empty(&self.reality_short_id)
            } else {
                None
            },
            obfs_type: if self.is_hysteria2() { obfs_type } else { None },
            obfs_password: if self.is_hysteria2() {
                obfs_password
            } else {
                None
            },
            ports: if self.is_hysteria2() {
                non_empty(&self.ports)
            } else {
                None
            },
            pin_sha256: if self.is_hysteria2() {
                self.pin_sha256.clone()
            } else {
                None
            },
            up_mbps: if self.is_hysteria2() {
                self.up_mbps
            } else {
                None
            },
            down_mbps: if self.is_hysteria2() {
                self.down_mbps
            } else {
                None
            },
        };
        (!options.is_empty()).then_some(options)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ProxyLatencyState {
    Testing,
    Reachable(u64),
    Failed(String),
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ProxySubscriptionDialogState {
    pub(crate) id: Option<String>,
    pub(crate) name: String,
    pub(crate) url: nyaterm_core::SecretString,
    pub(crate) existing_url: Option<nyaterm_core::SecretString>,
    pub(crate) group_id: Option<String>,
    /// Raw text of the auto-update interval field, validated on save.
    pub(crate) auto_update_hours: String,
    pub(crate) search: String,
    pub(crate) fetched_nodes: Vec<nyaterm_core::proxy_nodes::ParsedProxyNode>,
    pub(crate) skipped_unsupported: usize,
    pub(crate) saved_keys: std::collections::HashSet<String>,
    pub(crate) selected_keys: std::collections::HashSet<String>,
    pub(crate) loading: bool,
    pub(crate) fetched: bool,
    pub(crate) testing_latency: bool,
    pub(crate) latencies: std::collections::HashMap<String, ProxyLatencyState>,
    pub(crate) latency_generation: u64,
    pub(crate) error: Option<String>,
    pub(crate) notice: Option<String>,
}

impl std::fmt::Debug for ProxySubscriptionDialogState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProxySubscriptionDialogState")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("url", &"<redacted>")
            .field("existing_url", &"<redacted>")
            .field("group_id", &self.group_id)
            .field("auto_update_hours", &self.auto_update_hours)
            .field("search", &self.search)
            .field("fetched_count", &self.fetched_nodes.len())
            .field("selected_count", &self.selected_keys.len())
            .field("loading", &self.loading)
            .field("fetched", &self.fetched)
            .field("error", &self.error)
            .field("notice", &self.notice)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use nyaterm_core::models::network::TunnelConfig;

    use super::{NetworkProxyEditorField, NetworkProxyEditorState, NetworkTunnelEditorState};

    #[test]
    fn tunnel_copy_preserves_configuration_without_identity_or_activation() {
        for tunnel_type in ["local", "remote", "dynamic"] {
            let source = TunnelConfig {
                id: "source".into(),
                name: "Development".into(),
                tunnel_type: tunnel_type.into(),
                connection_id: Some("gateway".into()),
                listen_port: 8080,
                target_host: "10.0.0.5".into(),
                target_port: if tunnel_type == "dynamic" { 0 } else { 80 },
                is_open: true,
                auto_open: true,
                bind_localhost: false,
                group_id: Some("development".into()),
            };
            let mut copy = NetworkTunnelEditorState::for_copy(source.clone());
            assert!(copy.is_copy);
            assert_eq!(copy.id, None);
            assert!(!copy.is_open);
            assert!(!copy.auto_open);
            assert_eq!(copy.name, "Development (copy)");
            assert_eq!(copy.tunnel_type, source.tunnel_type);
            assert_eq!(copy.connection_id, source.connection_id);
            assert_eq!(copy.listen_port, "8080");
            assert_eq!(copy.target_host, source.target_host);
            assert_eq!(
                copy.target_port,
                if tunnel_type == "dynamic" { "" } else { "80" }
            );
            assert_eq!(copy.bind_localhost, source.bind_localhost);
            assert_eq!(copy.group_id, source.group_id);
            copy.name = "Edited copy".into();
            copy.target_host = "10.0.0.6".into();
            assert_eq!(source.name, "Development");
            assert_eq!(source.target_host, "10.0.0.5");
        }
    }

    #[test]
    fn tunnel_editor_keeps_existing_identity_and_flags_but_new_draft_has_no_identity() {
        let source = TunnelConfig {
            id: "existing".into(),
            is_open: true,
            auto_open: true,
            ..TunnelConfig::default()
        };
        let edit = NetworkTunnelEditorState::from_tunnel(source, Some("existing".into()));
        assert_eq!(edit.id.as_deref(), Some("existing"));
        assert!(edit.is_open && edit.auto_open);
        assert!(!edit.is_copy);
        let new = NetworkTunnelEditorState::from_tunnel(TunnelConfig::default(), None);
        assert_eq!(new.id, None);
        assert!(!new.is_copy && !new.is_open && !new.auto_open);
        assert!(new.listen_port.is_empty());
        assert!(new.target_port.is_empty());
        assert_eq!(new.target_host, "127.0.0.1");
    }

    #[test]
    fn proxy_editor_debug_output_redacts_password_and_command() {
        let secret = "nya-proxy-secret-never-log";
        let state = NetworkProxyEditorState {
            id: None,
            name: "Test".to_string(),
            original_name: "Test".to_string(),
            protocol: "proxycommand".to_string(),
            host: "localhost".to_string(),
            port: "22".to_string(),
            command: secret.to_string(),
            username: "tester".to_string(),
            password: secret.to_string().into(),
            existing_password: Some(secret.to_string().into()),
            password_id: None,
            group_id: None,
            import_uri: secret.to_string().into(),
            sni: String::new(),
            insecure: false,
            fingerprint: String::new(),
            security: "tls".to_string(),
            flow: String::new(),
            transport: "tcp".to_string(),
            transport_path: String::new(),
            transport_host: String::new(),
            service_name: String::new(),
            reality_public_key: secret.to_string(),
            reality_short_id: secret.to_string(),
            obfs_type: String::new(),
            obfs_password: secret.to_string().into(),
            existing_obfs_password: Some(secret.to_string().into()),
            ports: String::new(),
            alpn: Vec::new(),
            pin_sha256: None,
            up_mbps: None,
            down_mbps: None,
            subscription_id: None,
            subscription_node_key: None,
            subscription_custom_name: None,
            focused_field: NetworkProxyEditorField::Name,
            error: None,
        };
        let output = format!("{state:?}");

        assert!(!output.contains(secret));
        assert!(output.contains("<redacted>"));
    }
}
