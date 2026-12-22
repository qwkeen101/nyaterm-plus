use rust_i18n::t;

use gpui::prelude::*;
use gpui::{Context, FontWeight, IntoElement, SharedString, div, px, rgb, rgba, svg};
use nyaterm_core::truncate_preview;
use nyaterm_ui::{NyaButton, NyaButtonVariant, NyaScrollable, NyaSelectOption};

use super::super::tunnel::tunnel_editor_selector;
use super::helpers::proxy_latency_badge;
use crate::features::{NyaTermApp, selects::NO_SELECTION_VALUE, text_inputs::TextInputSetup};
use crate::models::ProxySubscriptionDialogState;

pub(in crate::features::pages::tunnels) fn proxy_subscriptions_section(
    palette: crate::theme::ThemePalette,
    app: &NyaTermApp,
    cx: &mut Context<NyaTermApp>,
) -> Option<impl IntoElement> {
    let subscriptions = app.tunnel_state.proxy_subscriptions();
    if subscriptions.is_empty() {
        return None;
    }

    let mut rows = div().flex().flex_col();
    let count = subscriptions.len();
    for (idx, sub) in subscriptions.iter().enumerate() {
        let saved = app.tunnel_state.saved_count_for_subscription(&sub.id);
        let syncing = app.tunnel_state.is_subscription_syncing(&sub.id);
        let sub_id_sync = sub.id.clone();
        let sub_id_pick = sub.id.clone();
        let sub_id_del = sub.id.clone();
        let sub_name_del = sub.name.clone();
        let mut meta = if sub.last_fetched_count > 0 {
            t!(
                "network.subscriptionSavedCountOf",
                saved = saved,
                total = sub.last_fetched_count
            )
            .to_string()
        } else {
            t!("network.subscriptionSavedCount", saved = saved).to_string()
        };
        if let Some(hours) = sub.auto_update_hours {
            meta.push_str(" · ");
            meta.push_str(&t!("network.subscriptionAutoUpdateEvery", hours = hours));
        }
        let update_error = sub.last_update_error.as_deref().map(|error| {
            t!(
                "network.subscriptionLastUpdateFailed",
                error = truncate_preview(error, 80)
            )
            .to_string()
        });

        rows = rows.child(
            div()
                .px_3()
                .py(px(8.))
                .when(idx + 1 < count, |this| {
                    this.border_b_1().border_color(rgb(palette.border))
                })
                .flex()
                .items_center()
                .justify_between()
                .gap_2()
                .hover(|this| this.bg(rgb(palette.hover)))
                .child(
                    div()
                        .min_w_0()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .text_size(nyaterm_ui::typography::UI_COMPACT_REMS)
                                .font_weight(FontWeight(600.))
                                .text_color(rgb(palette.text))
                                .truncate()
                                .child(truncate_preview(&sub.name, 36)),
                        )
                        .child(
                            div()
                                .text_size(nyaterm_ui::typography::UI_CAPTION_REMS)
                                .text_color(rgb(palette.text_muted))
                                .child(meta),
                        )
                        .when_some(update_error, |this, error| {
                            this.child(
                                div()
                                    .text_size(nyaterm_ui::typography::UI_CAPTION_REMS)
                                    .text_color(rgb(palette.danger))
                                    .truncate()
                                    .child(error),
                            )
                        }),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_1()
                        .child(
                            NyaButton::new(
                                SharedString::from(format!("proxy-sub-sync-{}", sub.id)),
                                "",
                            )
                            .icon("icons/fe/refresh.svg")
                            .variant(NyaButtonVariant::Ghost)
                            .compact()
                            .loading(syncing)
                            .disabled(syncing)
                            .tooltip(t!("network.subscriptionUpdateSavedTooltip"))
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    this.sync_proxy_subscription(sub_id_sync.clone(), cx);
                                },
                            )),
                        )
                        .child(
                            NyaButton::new(
                                SharedString::from(format!("proxy-sub-pick-{}", sub.id)),
                                "",
                            )
                            .icon("icons/view-list.svg")
                            .variant(NyaButtonVariant::Ghost)
                            .compact()
                            .tooltip(t!("network.subscriptionPickNodesTooltip"))
                            .on_click(cx.listener(
                                move |this, _, window, cx| {
                                    this.open_proxy_subscription_dialog(
                                        Some(sub_id_pick.clone()),
                                        true,
                                        window,
                                        cx,
                                    );
                                },
                            )),
                        )
                        .child(
                            NyaButton::new(
                                SharedString::from(format!("proxy-sub-delete-{}", sub.id)),
                                "",
                            )
                            .icon("icons/net/delete.svg")
                            .variant(NyaButtonVariant::Ghost)
                            .compact()
                            .tooltip(t!("common.delete"))
                            .on_click(cx.listener(
                                move |this, _, window, cx| {
                                    this.open_proxy_subscription_delete_confirm(
                                        sub_id_del.clone(),
                                        sub_name_del.clone(),
                                        window,
                                        cx,
                                    );
                                },
                            )),
                        ),
                ),
        );
    }

    Some(
        div()
            .id("proxy-subscriptions-section")
            .rounded_md()
            .border_1()
            .border_color(rgb(palette.border))
            .child(
                div()
                    .h(px(30.))
                    .px_3()
                    .flex()
                    .items_center()
                    .justify_between()
                    .bg(rgba((palette.hover << 8) | 0x8c))
                    .border_b_1()
                    .border_color(rgb(palette.border))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                svg()
                                    .size(px(14.))
                                    .path("icons/settings/link.svg")
                                    .text_color(rgb(palette.text_muted)),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight(600.))
                                    .text_color(rgb(palette.text))
                                    .child(t!("network.subscriptions")),
                            )
                            .child(
                                div()
                                    .rounded_full()
                                    .px_1()
                                    .text_size(nyaterm_ui::typography::UI_MICRO_REMS)
                                    .text_color(rgb(palette.text_muted))
                                    .bg(rgba((palette.text_muted << 8) | 0x1f))
                                    .child(count.to_string()),
                            ),
                    ),
            )
            .child(rows),
    )
}

pub(in crate::features::pages::tunnels) fn network_proxy_subscription_dialog_content(
    palette: crate::theme::ThemePalette,
    dialog: ProxySubscriptionDialogState,
    app: &mut NyaTermApp,
    cx: &mut Context<NyaTermApp>,
) -> impl IntoElement {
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
    let selected_group = dialog
        .group_id
        .clone()
        .filter(|id| group_options.iter().any(|option| option.value() == id))
        .unwrap_or_else(|| NO_SELECTION_VALUE.to_string());

    let name_input = app.text_input_field(
        "network.proxy-sub.name",
        t!("network.subscriptionName"),
        &dialog.name,
        TextInputSetup::placeholder(t!("network.subscriptionNamePlaceholder")),
        cx,
    );
    let url_placeholder = if dialog.existing_url.is_some() {
        t!("network.subscriptionUrlKeep")
    } else {
        t!("network.subscriptionUrlPlaceholder")
    };
    let url_input = app.text_input_field(
        "network.proxy-sub.url",
        t!("network.subscriptionUrl"),
        dialog.url.expose_secret(),
        TextInputSetup {
            placeholder: url_placeholder.into(),
            masked: true,
            kind: nyaterm_ui::NyaInputKind::Password,
            multi_line: false,
            submit_on_enter: false,
            code: false,
        },
        cx,
    );
    let auto_update_input = app.text_input_field(
        "network.proxy-sub.auto-update",
        t!("network.subscriptionAutoUpdateHours"),
        &dialog.auto_update_hours,
        TextInputSetup::placeholder(t!("network.subscriptionAutoUpdateOff")),
        cx,
    );
    let search_input = dialog.fetched.then(|| {
        app.text_input_field(
            "network.proxy-sub.search",
            t!("network.subscriptionSearchNodes"),
            &dialog.search,
            TextInputSetup::placeholder(t!("network.subscriptionSearchPlaceholder")),
            cx,
        )
    });

    let query = dialog.search.trim().to_ascii_lowercase();
    let filtered_nodes: Vec<_> = dialog
        .fetched_nodes
        .iter()
        .filter(|node| {
            query.is_empty()
                || node.name.to_ascii_lowercase().contains(&query)
                || node.host.to_ascii_lowercase().contains(&query)
                || node.protocol.to_ascii_lowercase().contains(&query)
        })
        .cloned()
        .collect();
    let total_nodes = dialog.fetched_nodes.len();
    let selected_count = dialog.selected_keys.len();

    let mut node_rows = div().flex().flex_col();
    if filtered_nodes.is_empty() {
        node_rows = node_rows.child(
            div()
                .px_3()
                .py_4()
                .text_xs()
                .text_color(rgb(palette.text_muted))
                .child(t!("network.subscriptionNoMatchingNodes")),
        );
    } else {
        for (idx, node) in filtered_nodes.iter().enumerate() {
            let checked = dialog.selected_keys.contains(&node.source_key);
            let already_saved = dialog.saved_keys.contains(&node.source_key);
            let latency_state = dialog.latencies.get(&node.source_key).cloned();
            let key_for_click = node.source_key.clone();
            let badge = node.summary_badge();
            let endpoint = format!("{}:{}", node.host, node.port);

            node_rows = node_rows.child(
                div()
                    .id(SharedString::from(format!("proxy-sub-node-{idx}")))
                    .px_3()
                    .py(px(7.))
                    .when(idx > 0, |this| {
                        this.border_t_1().border_color(rgb(palette.border))
                    })
                    .flex()
                    .items_center()
                    .gap_2()
                    .cursor_pointer()
                    .bg(if checked {
                        rgba((palette.link << 8) | 0x16)
                    } else {
                        rgba(0x00000000)
                    })
                    .hover(|this| this.bg(rgb(palette.hover)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.toggle_proxy_subscription_node(key_for_click.clone(), cx);
                    }))
                    .child(
                        div()
                            .size(px(16.))
                            .flex_none()
                            .rounded_sm()
                            .border_1()
                            .border_color(rgb(if checked {
                                palette.link
                            } else {
                                palette.border
                            }))
                            .bg(if checked {
                                rgb(palette.link)
                            } else {
                                rgb(palette.surface)
                            })
                            .flex()
                            .items_center()
                            .justify_center()
                            .when(checked, |this| {
                                this.child(
                                    svg()
                                        .size(px(11.))
                                        .path("icons/check.svg")
                                        .text_color(rgb(0xffffff)),
                                )
                            }),
                    )
                    .child(
                        div()
                            .min_w_0()
                            .flex_1()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_size(nyaterm_ui::typography::UI_CAPTION_REMS)
                                            .font_weight(FontWeight(600.))
                                            .text_color(rgb(palette.text))
                                            .truncate()
                                            .child(truncate_preview(&node.name, 46)),
                                    )
                                    .child(
                                        div()
                                            .flex_none()
                                            .rounded_sm()
                                            .px(px(5.))
                                            .py(px(1.))
                                            .bg(rgba((palette.text_muted << 8) | 0x22))
                                            .text_size(nyaterm_ui::typography::UI_MICRO_REMS)
                                            .text_color(rgb(palette.text_muted))
                                            .child(badge),
                                    )
                                    .when(already_saved, |this| {
                                        this.child(
                                            div()
                                                .flex_none()
                                                .rounded_sm()
                                                .px(px(5.))
                                                .py(px(1.))
                                                .bg(rgba((palette.link << 8) | 0x24))
                                                .text_size(nyaterm_ui::typography::UI_MICRO_REMS)
                                                .text_color(rgb(palette.link))
                                                .child(t!("network.subscriptionNodeSaved")),
                                        )
                                    }),
                            )
                            .child(
                                div()
                                    .font_family(crate::features::shell::gpui_code_font_family())
                                    .text_size(nyaterm_ui::typography::UI_MICRO_REMS)
                                    .text_color(rgb(palette.text_dimmed))
                                    .truncate()
                                    .child(truncate_preview(&endpoint, 64)),
                            ),
                    )
                    .when_some(latency_state, |this, state| {
                        this.child(proxy_latency_badge(palette, &state))
                    }),
            );
        }
    }

    div()
        .flex()
        .flex_col()
        .gap_3()
        .child(
            div()
                .text_size(nyaterm_ui::typography::UI_CAPTION_REMS)
                .text_color(rgb(palette.text_muted))
                .child(t!("network.subscriptionDialogDescription")),
        )
        .child(
            div()
                .grid()
                .grid_cols(3)
                .gap_2()
                .child(name_input)
                .child(tunnel_editor_selector(
                    app,
                    palette,
                    "network-proxy-sub-group",
                    t!("network.subscriptionDefaultGroup"),
                    group_options,
                    selected_group,
                    cx,
                ))
                .child(auto_update_input),
        )
        .child(
            div()
                .flex()
                .items_end()
                .gap_2()
                .child(div().flex_1().min_w_0().child(url_input))
                .child(
                    NyaButton::new(
                        "network-proxy-sub-fetch",
                        t!("network.subscriptionFetchNodes"),
                    )
                    .variant(NyaButtonVariant::Secondary)
                    .form_control()
                    .loading(dialog.loading)
                    .disabled(dialog.loading)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.fetch_proxy_subscription_dialog_nodes(cx);
                    })),
                ),
        )
        .when_some(dialog.notice.clone(), |this, notice| {
            this.child(
                div()
                    .text_xs()
                    .text_color(rgb(palette.text_muted))
                    .child(notice),
            )
        })
        .when(dialog.fetched, |this| {
            let has_latencies = !dialog.latencies.is_empty();
            let testing_latency = dialog.testing_latency;
            this.child(
                div()
                    .flex()
                    .items_end()
                    .gap_2()
                    .child(div().flex_1().min_w_0().children(search_input))
                    .child(
                        NyaButton::new(
                            "network-proxy-sub-test-latency",
                            t!("network.proxyTestLatency"),
                        )
                        .icon("icons/networktools.svg")
                        .variant(NyaButtonVariant::Secondary)
                        .compact()
                        .loading(testing_latency)
                        .disabled(testing_latency || filtered_nodes.is_empty())
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.test_subscription_dialog_nodes_latency(cx);
                        })),
                    )
                    .when(has_latencies, |this| {
                        this.child(
                            NyaButton::new(
                                "network-proxy-sub-sort-latency",
                                t!("network.proxySortByLatency"),
                            )
                            .variant(NyaButtonVariant::Ghost)
                            .compact()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.sort_subscription_nodes_by_latency(cx);
                            })),
                        )
                    })
                    .child(
                        NyaButton::new(
                            "network-proxy-sub-select-all",
                            t!("network.subscriptionSelectFiltered"),
                        )
                        .variant(NyaButtonVariant::Ghost)
                        .compact()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.select_filtered_proxy_subscription_nodes(true, cx);
                        })),
                    )
                    .child(
                        NyaButton::new(
                            "network-proxy-sub-clear-all",
                            t!("network.subscriptionClearFiltered"),
                        )
                        .variant(NyaButtonVariant::Ghost)
                        .compact()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.select_filtered_proxy_subscription_nodes(false, cx);
                        })),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .text_xs()
                    .text_color(rgb(palette.text_muted))
                    .child(
                        t!(
                            "network.subscriptionSelectedSummary",
                            selected = selected_count,
                            total = total_nodes
                        )
                        .to_string(),
                    ),
            )
            .child(
                div()
                    .id("network-proxy-sub-node-list")
                    .max_h(px(250.))
                    .overflow_y_scrollbar()
                    .rounded_md()
                    .border_1()
                    .border_color(rgb(palette.border))
                    .child(node_rows),
            )
        })
        .when_some(dialog.error.clone(), |this, error| {
            this.child(div().text_xs().text_color(rgb(palette.danger)).child(error))
        })
}
