use std::collections::HashSet;

use crate::models::{
    NetworkGroupEditorState, NetworkProxyEditorField, NetworkProxyEditorState, NetworkTab,
    NetworkTunnelEditorField, NetworkTunnelEditorState,
};

/// Write the group draft's name.
pub(super) fn set_network_group_editor_name(
    group_editor: &mut Option<NetworkGroupEditorState>,
    text: String,
) -> bool {
    let Some(editor) = group_editor.as_mut() else {
        return false;
    };
    editor.name = text;
    editor.error = None;
    true
}

pub(super) fn set_network_group_editor_error(
    group_editor: &mut Option<NetworkGroupEditorState>,
    error: String,
) -> bool {
    let Some(editor) = group_editor.as_mut() else {
        return false;
    };
    editor.error = Some(error);
    true
}

pub(super) fn remove_network_item_references(
    tunnel_editor: &mut Option<NetworkTunnelEditorState>,
    proxy_editor: &mut Option<NetworkProxyEditorState>,
    tab: NetworkTab,
    id: &str,
) {
    match tab {
        NetworkTab::Tunnels => {
            if tunnel_editor
                .as_ref()
                .is_some_and(|editor| editor.id.as_deref() == Some(id))
            {
                *tunnel_editor = None;
            }
        }
        NetworkTab::Proxies => {
            if proxy_editor
                .as_ref()
                .is_some_and(|editor| editor.id.as_deref() == Some(id))
            {
                *proxy_editor = None;
            }
        }
    }
}

pub(super) fn remove_network_group_references(
    group_editor: &mut Option<NetworkGroupEditorState>,
    expanded_sections: &mut HashSet<String>,
    tab: NetworkTab,
    group_id: &str,
) {
    expanded_sections.remove(&network_section_key(tab, group_id));
    if group_editor
        .as_ref()
        .is_some_and(|editor| editor.tab == tab && editor.id.as_deref() == Some(group_id))
    {
        *group_editor = None;
    }
}

pub(super) fn clear_network_tunnel_editor(tunnel_editor: &mut Option<NetworkTunnelEditorState>) {
    *tunnel_editor = None;
}

/// Write one field of the tunnel draft.
///
/// A port field keeps only digits: the boxes accept anything typed, and the
/// draft is what gets validated and saved.
pub(super) fn set_network_tunnel_editor_field(
    tunnel_editor: &mut Option<NetworkTunnelEditorState>,
    field: NetworkTunnelEditorField,
    text: String,
) -> bool {
    let Some(editor) = tunnel_editor.as_mut() else {
        return false;
    };
    editor.focused_field = field;
    let text = match field {
        NetworkTunnelEditorField::ListenPort | NetworkTunnelEditorField::TargetPort => {
            text.chars().filter(char::is_ascii_digit).collect()
        }
        _ => text,
    };
    *network_tunnel_editor_field_mut(editor) = text;
    editor.error = None;
    true
}

fn network_tunnel_editor_field_mut(editor: &mut NetworkTunnelEditorState) -> &mut String {
    match editor.focused_field {
        NetworkTunnelEditorField::Name => &mut editor.name,
        NetworkTunnelEditorField::ListenPort => &mut editor.listen_port,
        NetworkTunnelEditorField::TargetHost => &mut editor.target_host,
        NetworkTunnelEditorField::TargetPort => &mut editor.target_port,
    }
}

pub(super) fn set_network_tunnel_type(
    tunnel_editor: &mut Option<NetworkTunnelEditorState>,
    tunnel_type: &str,
) -> Option<String> {
    let editor = tunnel_editor.as_mut()?;
    editor.tunnel_type = match tunnel_type {
        "remote" => "remote",
        "dynamic" => "dynamic",
        _ => "local",
    }
    .to_string();
    if editor.is_dynamic() {
        editor.focused_field = match editor.focused_field {
            NetworkTunnelEditorField::TargetHost | NetworkTunnelEditorField::TargetPort => {
                NetworkTunnelEditorField::ListenPort
            }
            field => field,
        };
    }
    editor.error = None;
    Some(editor.tunnel_type.clone())
}

pub(super) fn set_network_tunnel_connection(
    tunnel_editor: &mut Option<NetworkTunnelEditorState>,
    connection_id: Option<String>,
) -> bool {
    let Some(editor) = tunnel_editor.as_mut() else {
        return false;
    };
    editor.connection_id = connection_id;
    editor.error = None;
    true
}

pub(super) fn set_network_tunnel_group(
    tunnel_editor: &mut Option<NetworkTunnelEditorState>,
    group_id: Option<String>,
) -> bool {
    let Some(editor) = tunnel_editor.as_mut() else {
        return false;
    };
    editor.group_id = group_id;
    editor.error = None;
    true
}

pub(super) fn set_network_tunnel_bind_localhost(
    tunnel_editor: &mut Option<NetworkTunnelEditorState>,
    bind_localhost: bool,
) -> bool {
    let Some(editor) = tunnel_editor.as_mut() else {
        return false;
    };
    editor.bind_localhost = bind_localhost;
    editor.error = None;
    true
}

pub(super) fn toggle_network_tunnel_auto_open(
    tunnel_editor: &mut Option<NetworkTunnelEditorState>,
) -> Option<bool> {
    let editor = tunnel_editor.as_mut()?;
    editor.auto_open = !editor.auto_open;
    editor.error = None;
    Some(editor.auto_open)
}

pub(super) fn set_network_tunnel_editor_error(
    tunnel_editor: &mut Option<NetworkTunnelEditorState>,
    error: String,
) -> bool {
    let Some(editor) = tunnel_editor.as_mut() else {
        return false;
    };
    editor.error = Some(error);
    true
}

pub(super) fn clear_network_proxy_editor(proxy_editor: &mut Option<NetworkProxyEditorState>) {
    *proxy_editor = None;
}

/// Write one field of the proxy draft.
///
/// The port keeps only digits: the box accepts anything typed, and the draft is
/// what gets validated and saved.
pub(super) fn set_network_proxy_editor_field(
    proxy_editor: &mut Option<NetworkProxyEditorState>,
    field: NetworkProxyEditorField,
    text: String,
) -> bool {
    let Some(editor) = proxy_editor.as_mut() else {
        return false;
    };
    editor.focused_field = field;
    let text = match field {
        NetworkProxyEditorField::Port => text.chars().filter(char::is_ascii_digit).collect(),
        _ => text,
    };
    *network_proxy_editor_field_mut(editor) = text;
    editor.error = None;
    true
}

fn network_proxy_editor_field_mut(editor: &mut NetworkProxyEditorState) -> &mut String {
    match editor.focused_field {
        NetworkProxyEditorField::Name => &mut editor.name,
        NetworkProxyEditorField::Host => &mut editor.host,
        NetworkProxyEditorField::Port => &mut editor.port,
        NetworkProxyEditorField::Command => &mut editor.command,
        NetworkProxyEditorField::Username => &mut editor.username,
        NetworkProxyEditorField::Password => editor.password.expose_secret_mut(),
        NetworkProxyEditorField::ImportUri => editor.import_uri.expose_secret_mut(),
        NetworkProxyEditorField::Sni => &mut editor.sni,
        NetworkProxyEditorField::Fingerprint => &mut editor.fingerprint,
        NetworkProxyEditorField::Flow => &mut editor.flow,
        NetworkProxyEditorField::TransportPath => &mut editor.transport_path,
        NetworkProxyEditorField::TransportHost => &mut editor.transport_host,
        NetworkProxyEditorField::ServiceName => &mut editor.service_name,
        NetworkProxyEditorField::RealityPublicKey => &mut editor.reality_public_key,
        NetworkProxyEditorField::RealityShortId => &mut editor.reality_short_id,
        NetworkProxyEditorField::ObfsPassword => editor.obfs_password.expose_secret_mut(),
        NetworkProxyEditorField::Ports => &mut editor.ports,
    }
}

pub(super) fn set_network_proxy_protocol(
    proxy_editor: &mut Option<NetworkProxyEditorState>,
    protocol: &str,
) -> Option<String> {
    let editor = proxy_editor.as_mut()?;
    let next = match protocol {
        "http" => "http",
        "proxycommand" => "proxycommand",
        "vless" => "vless",
        "hysteria2" => "hysteria2",
        "trojan" => "trojan",
        _ => "socks5",
    };
    let changed = editor.protocol != next;
    editor.protocol = next.to_string();
    if changed {
        if editor.is_singbox_node() && (editor.port.is_empty() || editor.port == "1080") {
            editor.port = "443".to_string();
        }
        if editor.is_singbox_node() && editor.host == "127.0.0.1" {
            editor.host.clear();
        }
        if editor.is_vless() && editor.security.is_empty() {
            editor.security = "reality".to_string();
        }
        if editor.is_trojan() && (editor.security.is_empty() || editor.security == "reality") {
            editor.security = "tls".to_string();
        }
        if (editor.is_vless() || editor.is_trojan()) && editor.transport.is_empty() {
            editor.transport = "tcp".to_string();
        }
        if editor.is_vless() && editor.fingerprint.is_empty() {
            editor.fingerprint = "chrome".to_string();
        }
    }
    if editor.is_proxy_command() {
        editor.focused_field = match editor.focused_field {
            NetworkProxyEditorField::Host
            | NetworkProxyEditorField::Port
            | NetworkProxyEditorField::Username
            | NetworkProxyEditorField::Password => NetworkProxyEditorField::Command,
            field => field,
        };
    } else if editor.focused_field == NetworkProxyEditorField::Command {
        editor.focused_field = NetworkProxyEditorField::Host;
    }
    editor.error = None;
    Some(editor.protocol.clone())
}

pub(super) fn set_network_proxy_security(
    proxy_editor: &mut Option<NetworkProxyEditorState>,
    security: &str,
) -> bool {
    let Some(editor) = proxy_editor.as_mut() else {
        return false;
    };
    editor.security = match security {
        "reality" => "reality",
        "none" => "none",
        _ => "tls",
    }
    .to_string();
    if editor.security == "reality" && editor.fingerprint.is_empty() {
        editor.fingerprint = "chrome".to_string();
    }
    editor.error = None;
    true
}

pub(super) fn set_network_proxy_transport(
    proxy_editor: &mut Option<NetworkProxyEditorState>,
    transport: &str,
) -> bool {
    let Some(editor) = proxy_editor.as_mut() else {
        return false;
    };
    editor.transport = match transport {
        "ws" => "ws",
        "grpc" => "grpc",
        "httpupgrade" => "httpupgrade",
        "http" => "http",
        _ => "tcp",
    }
    .to_string();
    editor.error = None;
    true
}

pub(super) fn set_network_proxy_obfs_type(
    proxy_editor: &mut Option<NetworkProxyEditorState>,
    obfs_type: &str,
) -> bool {
    let Some(editor) = proxy_editor.as_mut() else {
        return false;
    };
    editor.obfs_type = match obfs_type {
        "salamander" => "salamander".to_string(),
        _ => String::new(),
    };
    editor.error = None;
    true
}

pub(super) fn toggle_network_proxy_insecure(
    proxy_editor: &mut Option<NetworkProxyEditorState>,
) -> Option<bool> {
    let editor = proxy_editor.as_mut()?;
    editor.insecure = !editor.insecure;
    editor.error = None;
    Some(editor.insecure)
}

pub(super) fn apply_parsed_network_proxy_node(
    proxy_editor: &mut Option<NetworkProxyEditorState>,
    node: &nyaterm_core::proxy_nodes::ParsedProxyNode,
) -> bool {
    let Some(editor) = proxy_editor.as_mut() else {
        return false;
    };
    if editor.name.trim().is_empty() || editor.id.is_none() {
        editor.name = node.name.clone();
    }
    editor.protocol = node.protocol.clone();
    editor.host = node.host.clone();
    editor.port = node.port.to_string();
    editor.username = node.username.clone().unwrap_or_default();
    editor.password = node.password.clone().unwrap_or_default();
    editor.existing_password = None;
    editor.password_id = None;
    let opts = node.node_options.clone().unwrap_or_default();
    editor.sni = opts.sni.unwrap_or_default();
    editor.insecure = opts.insecure;
    editor.fingerprint = opts.fingerprint.unwrap_or_default();
    editor.security = opts.security.unwrap_or_else(|| {
        if matches!(node.protocol.as_str(), "vless" | "trojan") {
            "tls".to_string()
        } else {
            String::new()
        }
    });
    editor.flow = opts.flow.unwrap_or_default();
    editor.transport = opts.transport.unwrap_or_else(|| "tcp".to_string());
    editor.transport_path = opts.transport_path.unwrap_or_default();
    editor.transport_host = opts.transport_host.unwrap_or_default();
    editor.service_name = opts.service_name.unwrap_or_default();
    editor.reality_public_key = opts.reality_public_key.unwrap_or_default();
    editor.reality_short_id = opts.reality_short_id.unwrap_or_default();
    editor.obfs_type = opts.obfs_type.unwrap_or_default();
    editor.obfs_password = opts.obfs_password.unwrap_or_default();
    editor.existing_obfs_password = None;
    editor.ports = opts.ports.unwrap_or_default();
    editor.alpn = opts.alpn;
    editor.pin_sha256 = opts.pin_sha256;
    editor.up_mbps = opts.up_mbps;
    editor.down_mbps = opts.down_mbps;
    editor.error = None;
    true
}

pub(super) fn set_network_proxy_group(
    proxy_editor: &mut Option<NetworkProxyEditorState>,
    group_id: Option<String>,
) -> bool {
    let Some(editor) = proxy_editor.as_mut() else {
        return false;
    };
    editor.group_id = group_id;
    editor.error = None;
    true
}

pub(super) fn set_network_proxy_editor_error(
    proxy_editor: &mut Option<NetworkProxyEditorState>,
    error: String,
) -> bool {
    let Some(editor) = proxy_editor.as_mut() else {
        return false;
    };
    editor.error = Some(error);
    true
}

fn network_section_key(tab: NetworkTab, section_id: &str) -> String {
    match tab {
        NetworkTab::Tunnels => format!("tunnel:{section_id}"),
        NetworkTab::Proxies => format!("proxy:{section_id}"),
    }
}
