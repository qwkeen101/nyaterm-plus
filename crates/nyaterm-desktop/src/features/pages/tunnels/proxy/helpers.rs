use gpui::prelude::*;
use gpui::{IntoElement, div, px, rgb, rgba};
use nyaterm_core::ProxyConfig;
use rust_i18n::t;

use crate::models::ProxyLatencyState;
use crate::theme::ThemePalette;

pub(in crate::features::pages::tunnels) fn proxy_protocol_label(protocol: &str) -> &'static str {
    match protocol {
        "socks5" => "SOCKS5",
        "http" => "HTTP",
        "proxycommand" => "ProxyCommand",
        "vless" => "VLESS",
        "hysteria2" => "Hysteria2",
        "trojan" => "Trojan",
        _ => "Proxy",
    }
}

pub(in crate::features::pages::tunnels) fn proxy_protocol_detail_label(
    proxy: &ProxyConfig,
) -> String {
    match proxy.protocol.as_str() {
        "vless" => match proxy
            .node_options
            .as_ref()
            .and_then(|opts| opts.security.as_deref())
        {
            Some("reality") => "VLESS · Reality".to_string(),
            Some("tls") => "VLESS · TLS".to_string(),
            _ => "VLESS".to_string(),
        },
        "hysteria2" => {
            if proxy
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
        "trojan" => match proxy
            .node_options
            .as_ref()
            .and_then(|opts| opts.security.as_deref())
        {
            Some("reality") => "Trojan · Reality".to_string(),
            Some("none") => "Trojan".to_string(),
            _ => "Trojan · TLS".to_string(),
        },
        other => proxy_protocol_label(other).to_string(),
    }
}

pub(in crate::features::pages::tunnels) fn proxy_latency_badge(
    palette: ThemePalette,
    state: &ProxyLatencyState,
) -> impl IntoElement {
    let (label, color) = match state {
        ProxyLatencyState::Testing => (t!("network.proxyTesting").to_string(), palette.text_muted),
        ProxyLatencyState::Reachable(ms) => {
            let color = if *ms <= 250 {
                palette.success
            } else if *ms <= 600 {
                palette.warning
            } else {
                palette.danger
            };
            (format!("{ms} ms"), color)
        }
        ProxyLatencyState::Failed(reason) => {
            let label = if reason.eq_ignore_ascii_case("timeout") {
                t!("network.proxyLatencyTimeout").to_string()
            } else {
                t!("network.proxyLatencyFailed").to_string()
            };
            (label, palette.danger)
        }
    };

    div()
        .flex_none()
        .rounded_sm()
        .px(px(5.))
        .py(px(1.))
        .bg(rgba((color << 8) | 0x22))
        .font_family(crate::features::shell::gpui_code_font_family())
        .text_size(nyaterm_ui::typography::UI_MICRO_REMS)
        .text_color(rgb(color))
        .child(label)
}
