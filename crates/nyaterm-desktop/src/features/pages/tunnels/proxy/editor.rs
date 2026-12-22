use rust_i18n::t;

use std::borrow::Cow;

use gpui::prelude::*;
use gpui::{Context, IntoElement, SharedString, div, px, rgb};

use super::super::tunnel::tunnel_editor_selector;
use super::helpers::proxy_protocol_label;
use crate::features::{NyaTermApp, selects::NO_SELECTION_VALUE, text_inputs::TextInputSetup};
use crate::models::{NetworkProxyEditorField, NetworkProxyEditorState};
use nyaterm_ui::{
    NyaButton, NyaButtonVariant, NyaNumberInputOptions, NyaScrollable, NyaSelectOption, NyaSwitch,
};

pub(in crate::features::pages::tunnels) fn network_proxy_editor_content(
    palette: crate::theme::ThemePalette,
    editor: NetworkProxyEditorState,
    app: &mut NyaTermApp,
    cx: &mut Context<NyaTermApp>,
) -> impl IntoElement {
    let protocol_options = [
        "socks5",
        "http",
        "proxycommand",
        "vless",
        "hysteria2",
        "trojan",
    ]
    .into_iter()
    .map(|protocol| NyaSelectOption::new(protocol, proxy_protocol_label(protocol)))
    .collect();
    let selected_protocol = match editor.protocol.as_str() {
        "http" => "http",
        "proxycommand" => "proxycommand",
        "vless" => "vless",
        "hysteria2" => "hysteria2",
        "trojan" => "trojan",
        _ => "socks5",
    }
    .to_string();
    let mut group_options = vec![NyaSelectOption::new(
        NO_SELECTION_VALUE,
        t!("network.ungrouped"),
    )];
    group_options.extend(
        app.tunnel_state
            .proxy_groups()
            .iter()
            .map(|group| NyaSelectOption::new(group.id.clone(), group.name.clone())),
    );
    let selected_group = editor
        .group_id
        .clone()
        .filter(|id| group_options.iter().any(|option| option.value() == id))
        .unwrap_or_else(|| NO_SELECTION_VALUE.to_string());
    // A stored password is never shown, so the box says so in its placeholder
    // rather than putting a row of asterisks where the text would go.
    let password_placeholder = if editor.existing_password.is_some() || editor.password_id.is_some()
    {
        t!("network.proxyPasswordKeep")
    } else if editor.is_vless() {
        t!("network.proxyUuidPlaceholder")
    } else {
        Cow::Borrowed("")
    };
    let obfs_password_placeholder = if editor.existing_obfs_password.is_some() {
        t!("network.proxyPasswordKeep")
    } else {
        Cow::Borrowed("")
    };
    let name_input = proxy_editor_input(
        app,
        NetworkProxyEditorField::Name,
        t!("network.proxyName"),
        editor.name.clone(),
        TextInputSetup::placeholder(t!("network.proxyNamePlaceholder")),
        cx,
    );
    let is_command = editor.is_proxy_command();
    let is_vless = editor.is_vless();
    let is_hy2 = editor.is_hysteria2();
    let is_trojan = editor.is_trojan();
    let is_tls_transport_node = is_vless || is_trojan;
    let is_singbox = editor.is_singbox_node();

    let import_uri_input = is_singbox.then(|| {
        proxy_editor_input(
            app,
            NetworkProxyEditorField::ImportUri,
            t!("network.proxyImportLink"),
            editor.import_uri.expose_secret().to_owned(),
            TextInputSetup::placeholder(t!("network.proxyImportLinkPlaceholder")),
            cx,
        )
    });
    let command_input = is_command.then(|| {
        proxy_editor_input(
            app,
            NetworkProxyEditorField::Command,
            t!("network.proxyCommand"),
            editor.command.clone(),
            TextInputSetup::multi_line(t!("network.proxyCommandPlaceholder")),
            cx,
        )
    });
    let host_input = (!is_command).then(|| {
        proxy_editor_input(
            app,
            NetworkProxyEditorField::Host,
            t!("settings.proxyHost"),
            editor.host.clone(),
            TextInputSetup::placeholder(if is_singbox {
                "example.com"
            } else {
                "127.0.0.1"
            }),
            cx,
        )
    });
    let port_input = (!is_command).then(|| {
        proxy_editor_input(
            app,
            NetworkProxyEditorField::Port,
            t!("settings.proxyPort"),
            editor.port.clone(),
            TextInputSetup::default(),
            cx,
        )
    });
    let username_input = (!is_command && !is_singbox).then(|| {
        proxy_editor_input(
            app,
            NetworkProxyEditorField::Username,
            t!("network.proxyUsername"),
            editor.username.clone(),
            TextInputSetup::placeholder(t!("network.proxyUsernamePlaceholder")),
            cx,
        )
    });
    let password_caption = if is_vless {
        t!("network.proxyUuid")
    } else {
        t!("network.proxyPassword")
    };
    let password_input = (!is_command).then(|| {
        proxy_editor_input(
            app,
            NetworkProxyEditorField::Password,
            password_caption,
            editor.password.expose_secret().to_owned(),
            TextInputSetup {
                placeholder: password_placeholder.into(),
                masked: true,
                kind: nyaterm_ui::NyaInputKind::Password,
                multi_line: false,
                submit_on_enter: false,
                code: is_vless,
            },
            cx,
        )
    });
    let sni_input = is_singbox.then(|| {
        proxy_editor_input(
            app,
            NetworkProxyEditorField::Sni,
            t!("network.proxySni"),
            editor.sni.clone(),
            TextInputSetup::placeholder("www.microsoft.com"),
            cx,
        )
    });
    let fingerprint_input = is_tls_transport_node.then(|| {
        proxy_editor_input(
            app,
            NetworkProxyEditorField::Fingerprint,
            t!("network.proxyFingerprint"),
            editor.fingerprint.clone(),
            TextInputSetup::placeholder("chrome"),
            cx,
        )
    });
    let flow_input = (is_vless && editor.security == "reality").then(|| {
        proxy_editor_input(
            app,
            NetworkProxyEditorField::Flow,
            t!("network.proxyFlow"),
            editor.flow.clone(),
            TextInputSetup::placeholder("xtls-rprx-vision"),
            cx,
        )
    });
    let reality_pbk_input = (is_tls_transport_node && editor.security == "reality").then(|| {
        proxy_editor_input(
            app,
            NetworkProxyEditorField::RealityPublicKey,
            t!("network.proxyRealityPublicKey"),
            editor.reality_public_key.clone(),
            TextInputSetup::placeholder("pbk"),
            cx,
        )
    });
    let reality_sid_input = (is_tls_transport_node && editor.security == "reality").then(|| {
        proxy_editor_input(
            app,
            NetworkProxyEditorField::RealityShortId,
            t!("network.proxyRealityShortId"),
            editor.reality_short_id.clone(),
            TextInputSetup::placeholder("sid"),
            cx,
        )
    });
    let show_http_transport_fields =
        is_tls_transport_node && matches!(editor.transport.as_str(), "ws" | "httpupgrade" | "http");
    let transport_path_input = show_http_transport_fields.then(|| {
        proxy_editor_input(
            app,
            NetworkProxyEditorField::TransportPath,
            t!("network.proxyTransportPath"),
            editor.transport_path.clone(),
            TextInputSetup::placeholder("/"),
            cx,
        )
    });
    let transport_host_input = show_http_transport_fields.then(|| {
        proxy_editor_input(
            app,
            NetworkProxyEditorField::TransportHost,
            t!("network.proxyTransportHost"),
            editor.transport_host.clone(),
            TextInputSetup::placeholder("cdn.example.com"),
            cx,
        )
    });
    let service_name_input = (is_tls_transport_node && editor.transport == "grpc").then(|| {
        proxy_editor_input(
            app,
            NetworkProxyEditorField::ServiceName,
            t!("network.proxyGrpcServiceName"),
            editor.service_name.clone(),
            TextInputSetup::placeholder("grpc"),
            cx,
        )
    });
    let obfs_password_input = (is_hy2 && editor.obfs_type == "salamander").then(|| {
        proxy_editor_input(
            app,
            NetworkProxyEditorField::ObfsPassword,
            t!("network.proxyObfsPassword"),
            editor.obfs_password.expose_secret().to_owned(),
            TextInputSetup {
                placeholder: obfs_password_placeholder.into(),
                masked: true,
                kind: nyaterm_ui::NyaInputKind::Password,
                multi_line: false,
                submit_on_enter: false,
                code: false,
            },
            cx,
        )
    });
    let ports_input = is_hy2.then(|| {
        proxy_editor_input(
            app,
            NetworkProxyEditorField::Ports,
            t!("network.proxyPortHopping"),
            editor.ports.clone(),
            TextInputSetup::placeholder("20000-50000"),
            cx,
        )
    });

    let security_options = vec![
        NyaSelectOption::new("reality", "Reality"),
        NyaSelectOption::new("tls", "TLS"),
        NyaSelectOption::new("none", t!("network.proxySecurityNone")),
    ];
    let selected_security = match editor.security.as_str() {
        "reality" => "reality",
        "none" => "none",
        _ => "tls",
    }
    .to_string();
    let transport_options = vec![
        NyaSelectOption::new("tcp", "TCP"),
        NyaSelectOption::new("ws", "WebSocket"),
        NyaSelectOption::new("grpc", "gRPC"),
        NyaSelectOption::new("httpupgrade", "HTTPUpgrade"),
        NyaSelectOption::new("http", "HTTP/2"),
    ];
    let selected_transport = match editor.transport.as_str() {
        "ws" => "ws",
        "grpc" => "grpc",
        "httpupgrade" => "httpupgrade",
        "http" => "http",
        _ => "tcp",
    }
    .to_string();
    let obfs_options = vec![
        NyaSelectOption::new("none", t!("network.proxyObfsNone")),
        NyaSelectOption::new("salamander", "Salamander"),
    ];
    let selected_obfs = if editor.obfs_type == "salamander" {
        "salamander".to_string()
    } else {
        "none".to_string()
    };

    let protocol_fields = if is_command {
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(div().min_h(px(104.)).children(command_input))
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(palette.text_muted))
                    .child(t!("network.proxyCommandHint")),
            )
    } else if is_tls_transport_node {
        let show_insecure = editor.security == "tls";
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .grid()
                    .grid_cols(2)
                    .gap_2()
                    .children(host_input)
                    .children(port_input),
            )
            .children(password_input)
            .child(
                div()
                    .grid()
                    .grid_cols(2)
                    .gap_2()
                    .child(tunnel_editor_selector(
                        app,
                        palette,
                        "network-proxy-editor-security",
                        t!("network.proxySecurity"),
                        security_options,
                        selected_security,
                        cx,
                    ))
                    .child(tunnel_editor_selector(
                        app,
                        palette,
                        "network-proxy-editor-transport",
                        t!("network.proxyTransport"),
                        transport_options,
                        selected_transport,
                        cx,
                    )),
            )
            .child(
                div()
                    .grid()
                    .grid_cols(2)
                    .gap_2()
                    .children(sni_input)
                    .children(fingerprint_input),
            )
            .when(editor.security == "reality", |this| {
                this.child(
                    div()
                        .grid()
                        .grid_cols(2)
                        .gap_2()
                        .children(reality_pbk_input)
                        .children(reality_sid_input),
                )
                .children(flow_input)
            })
            .when(show_http_transport_fields, |this| {
                this.child(
                    div()
                        .grid()
                        .grid_cols(2)
                        .gap_2()
                        .children(transport_path_input)
                        .children(transport_host_input),
                )
            })
            .when(editor.transport == "grpc", |this| {
                this.children(service_name_input)
            })
            .when(show_insecure, |this| {
                this.child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .py_1()
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(palette.text_muted))
                                .child(t!("network.proxyAllowInsecure")),
                        )
                        .child(
                            NyaSwitch::new("network-proxy-editor-insecure")
                                .checked(editor.insecure)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.toggle_network_proxy_insecure(cx);
                                })),
                        ),
                )
            })
    } else if is_hy2 {
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .grid()
                    .grid_cols(2)
                    .gap_2()
                    .children(host_input)
                    .children(port_input),
            )
            .child(
                div()
                    .grid()
                    .grid_cols(2)
                    .gap_2()
                    .children(password_input)
                    .children(sni_input),
            )
            .child(
                div()
                    .grid()
                    .grid_cols(2)
                    .gap_2()
                    .child(tunnel_editor_selector(
                        app,
                        palette,
                        "network-proxy-editor-obfs",
                        t!("network.proxyObfs"),
                        obfs_options,
                        selected_obfs,
                        cx,
                    ))
                    .children(ports_input),
            )
            .when(editor.obfs_type == "salamander", |this| {
                this.children(obfs_password_input)
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .py_1()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(palette.text_muted))
                            .child(t!("network.proxyAllowInsecure")),
                    )
                    .child(
                        NyaSwitch::new("network-proxy-editor-insecure")
                            .checked(editor.insecure)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.toggle_network_proxy_insecure(cx);
                            })),
                    ),
            )
    } else {
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .grid()
                    .grid_cols(2)
                    .gap_2()
                    .children(host_input)
                    .children(port_input),
            )
            .child(
                div()
                    .grid()
                    .grid_cols(2)
                    .gap_2()
                    .children(username_input)
                    .children(password_input),
            )
    };

    div()
        .id("network-proxy-editor-scroll")
        .max_h(px(520.))
        .overflow_y_scrollbar()
        .pr_1()
        .flex()
        .flex_col()
        .gap_3()
        .child(
            div()
                .text_size(nyaterm_ui::typography::UI_CAPTION_REMS)
                .text_color(rgb(palette.text_muted))
                .child(t!("network.proxyDialogDescription")),
        )
        .child(
            div()
                .flex()
                .gap_3()
                .child(div().w(px(156.)).flex_none().child(tunnel_editor_selector(
                    app,
                    palette,
                    "network-proxy-editor-protocol",
                    t!("settings.proxyProtocol"),
                    protocol_options,
                    selected_protocol,
                    cx,
                )))
                .child(div().flex_1().min_w_0().child(name_input)),
        )
        .when(is_singbox, |this| {
            this.child(
                div()
                    .flex()
                    .items_end()
                    .gap_2()
                    .child(div().flex_1().min_w_0().children(import_uri_input))
                    .child(
                        NyaButton::new("network-proxy-parse-uri", t!("network.proxyParseLink"))
                            .variant(NyaButtonVariant::Secondary)
                            .form_control()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.parse_network_proxy_editor_uri(cx);
                            })),
                    ),
            )
        })
        .child(tunnel_editor_selector(
            app,
            palette,
            "network-proxy-editor-group",
            t!("network.group"),
            group_options,
            selected_group,
            cx,
        ))
        .child(protocol_fields)
        .when_some(editor.error.clone(), |this, error| {
            this.child(div().text_xs().text_color(rgb(palette.danger)).child(error))
        })
}

pub(in crate::features::pages::tunnels) fn proxy_editor_input(
    app: &mut NyaTermApp,
    field: NetworkProxyEditorField,
    caption: impl Into<SharedString>,
    value: String,
    setup: TextInputSetup,
    cx: &mut Context<NyaTermApp>,
) -> gpui::AnyElement {
    let caption: SharedString = caption.into();
    if field == NetworkProxyEditorField::Port {
        let palette = app.theme_palette();
        return div()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(palette.text_muted))
                    .child(caption),
            )
            .child(app.number_input_box(
                format!("network.proxy-editor.{}", proxy_editor_field_key(field)),
                &value,
                NyaNumberInputOptions::default().range(1.0, 65535.0),
                cx,
            ))
            .into_any_element();
    }

    app.text_input_field(
        format!("network.proxy-editor.{}", proxy_editor_field_key(field)),
        caption,
        &value,
        setup,
        cx,
    )
    .into_any_element()
}

/// The stable part of a proxy field's input id.
fn proxy_editor_field_key(field: NetworkProxyEditorField) -> &'static str {
    match field {
        NetworkProxyEditorField::Name => "name",
        NetworkProxyEditorField::Host => "host",
        NetworkProxyEditorField::Port => "port",
        NetworkProxyEditorField::Command => "command",
        NetworkProxyEditorField::Username => "username",
        NetworkProxyEditorField::Password => "password",
        NetworkProxyEditorField::ImportUri => "import_uri",
        NetworkProxyEditorField::Sni => "sni",
        NetworkProxyEditorField::Fingerprint => "fingerprint",
        NetworkProxyEditorField::Flow => "flow",
        NetworkProxyEditorField::TransportPath => "transport_path",
        NetworkProxyEditorField::TransportHost => "transport_host",
        NetworkProxyEditorField::ServiceName => "service_name",
        NetworkProxyEditorField::RealityPublicKey => "reality_public_key",
        NetworkProxyEditorField::RealityShortId => "reality_short_id",
        NetworkProxyEditorField::ObfsPassword => "obfs_password",
        NetworkProxyEditorField::Ports => "ports",
    }
}
