use std::collections::{HashMap, HashSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::StreamExt as _;
use futures::channel::mpsc::unbounded;
use gpui::{Context, Window};
use nyaterm_core::proxy_nodes::{
    ParsedProxyNode, apply_subscription_selection, parse_subscription_auto_update_hours,
    parse_subscription_content, subscription_auto_update_due, sync_saved_subscription_nodes,
};
use nyaterm_core::{ProxySubscription, uuid};
use nyaterm_store::StoreDomain;
use nyaterm_transport::singbox_proxy::{
    ProxyLatencyResult, ProxyLatencyTarget, fetch_proxy_subscription_blocking,
    probe_proxy_latencies_blocking,
};
use rust_i18n::t;

use crate::features::NyaTermApp;
use crate::features::view_widgets::dialogs::FormSaveCompletion;
use crate::models::{ProxyLatencyState, ProxySubscriptionDialogState};

const PROXY_LATENCY_TIMEOUT: Duration = Duration::from_secs(6);

#[derive(Clone, Copy, PartialEq, Eq)]
enum SubscriptionUpdateTrigger {
    /// The card's refresh button: progress and results go to the status bar.
    Manual,
    /// The background schedule: silent, failures stay on the card.
    Automatic,
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

impl NyaTermApp {
    pub(in crate::features) fn open_proxy_subscription_dialog(
        &mut self,
        subscription_id: Option<String>,
        auto_fetch: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let existing = subscription_id.as_deref().and_then(|id| {
            self.tunnel_state
                .proxy_subscriptions()
                .iter()
                .find(|sub| sub.id == id)
                .cloned()
        });
        let editing = existing.is_some();
        let saved_keys = subscription_id
            .as_deref()
            .map(|id| self.tunnel_state.saved_node_keys_for_subscription(id))
            .unwrap_or_default();

        let (name, existing_url, group_id, auto_update_hours) = match existing {
            Some(sub) => (
                sub.name,
                Some(sub.url),
                sub.group_id,
                sub.auto_update_hours
                    .map(|hours| hours.to_string())
                    .unwrap_or_default(),
            ),
            None => (String::new(), None, None, String::new()),
        };

        self.tunnel_state
            .set_subscription_dialog(Some(ProxySubscriptionDialogState {
                id: subscription_id,
                name,
                url: nyaterm_core::SecretString::default(),
                existing_url,
                group_id,
                auto_update_hours,
                search: String::new(),
                fetched_nodes: Vec::new(),
                skipped_unsupported: 0,
                selected_keys: saved_keys.clone(),
                saved_keys,
                loading: false,
                fetched: false,
                testing_latency: false,
                latencies: HashMap::new(),
                latency_generation: 0,
                error: None,
                notice: None,
            }));
        self.forget_text_inputs("network.proxy-sub.");
        cx.notify();

        let title = if editing {
            t!("network.manageSubscription").to_string()
        } else {
            t!("network.addSubscription").to_string()
        };
        self.open_async_form_dialog(
            (
                title,
                620.,
                t!("common.save").to_string(),
                |app, _, cx| app.network_proxy_subscription_dialog_content(cx),
                |app, completion, cx| app.save_proxy_subscription_dialog(completion, cx),
                |app, cx| app.close_proxy_subscription_dialog(cx),
            ),
            window,
            cx,
        );

        if auto_fetch && editing {
            self.fetch_proxy_subscription_dialog_nodes(cx);
        }
    }

    pub(in crate::features) fn close_proxy_subscription_dialog(&mut self, cx: &mut Context<Self>) {
        self.tunnel_state.set_subscription_dialog(None);
        self.forget_text_inputs("network.proxy-sub.");
        cx.notify();
    }

    pub(in crate::features) fn apply_proxy_subscription_input(
        &mut self,
        field: &str,
        text: String,
        cx: &mut Context<Self>,
    ) {
        let Some(dialog) = self.tunnel_state.subscription_dialog_mut() else {
            return;
        };
        match field {
            "name" => dialog.name = text,
            "url" => dialog.url = text.into(),
            "auto-update" => dialog.auto_update_hours = text,
            "search" => dialog.search = text,
            _ => return,
        }
        dialog.error = None;
        cx.notify();
    }

    pub(in crate::features) fn set_proxy_subscription_group(
        &mut self,
        group_id: Option<String>,
        cx: &mut Context<Self>,
    ) {
        let valid_group = group_id.filter(|id| self.tunnel_state.has_proxy_group(id));
        if let Some(dialog) = self.tunnel_state.subscription_dialog_mut() {
            dialog.group_id = valid_group;
            dialog.error = None;
            cx.notify();
        }
    }

    pub(in crate::features) fn toggle_proxy_subscription_node(
        &mut self,
        source_key: String,
        cx: &mut Context<Self>,
    ) {
        let Some(dialog) = self.tunnel_state.subscription_dialog_mut() else {
            return;
        };
        if !dialog.selected_keys.remove(&source_key) {
            dialog.selected_keys.insert(source_key);
        }
        dialog.error = None;
        cx.notify();
    }

    pub(in crate::features) fn select_filtered_proxy_subscription_nodes(
        &mut self,
        select_all: bool,
        cx: &mut Context<Self>,
    ) {
        let Some(dialog) = self.tunnel_state.subscription_dialog_mut() else {
            return;
        };
        let query = dialog.search.trim().to_ascii_lowercase();
        let matching_keys: Vec<String> = dialog
            .fetched_nodes
            .iter()
            .filter(|node| {
                query.is_empty()
                    || node.name.to_ascii_lowercase().contains(&query)
                    || node.host.to_ascii_lowercase().contains(&query)
                    || node.protocol.to_ascii_lowercase().contains(&query)
            })
            .map(|node| node.source_key.clone())
            .collect();
        if select_all {
            for key in matching_keys {
                dialog.selected_keys.insert(key);
            }
        } else {
            for key in matching_keys {
                dialog.selected_keys.remove(&key);
            }
        }
        cx.notify();
    }

    pub(in crate::features) fn fetch_proxy_subscription_dialog_nodes(
        &mut self,
        cx: &mut Context<Self>,
    ) {
        let Some(dialog) = self.tunnel_state.subscription_dialog_mut() else {
            return;
        };
        if dialog.loading {
            return;
        }
        let target_url = if !dialog.url.expose_secret().trim().is_empty() {
            dialog.url.expose_secret().trim().to_string()
        } else if let Some(existing) = dialog.existing_url.as_ref() {
            existing.expose_secret().trim().to_string()
        } else {
            dialog.error = Some(t!("network.subscriptionUrlRequired").to_string());
            cx.notify();
            return;
        };

        dialog.loading = true;
        dialog.testing_latency = false;
        dialog.latencies.clear();
        dialog.latency_generation = dialog.latency_generation.wrapping_add(1);
        dialog.error = None;
        dialog.notice = None;
        cx.notify();

        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    let body = fetch_proxy_subscription_blocking(&target_url)?;
                    parse_subscription_content(&body).map_err(anyhow::Error::from)
                })
                .await;

            let _ = this.update(cx, |app, cx| {
                let Some(dialog) = app.tunnel_state.subscription_dialog_mut() else {
                    return;
                };
                dialog.loading = false;
                match result {
                    Ok(parsed) => {
                        let available_keys: HashSet<String> = parsed
                            .nodes
                            .iter()
                            .map(|node| node.source_key.clone())
                            .collect();
                        // Keep only keys that were already saved/checked; never auto-check unsaved nodes.
                        dialog.selected_keys.retain(|key| {
                            available_keys.contains(key) || dialog.saved_keys.contains(key)
                        });
                        for saved_key in &dialog.saved_keys {
                            if available_keys.contains(saved_key) {
                                dialog.selected_keys.insert(saved_key.clone());
                            }
                        }
                        let count = parsed.nodes.len();
                        let skipped = parsed.skipped_unsupported;
                        dialog.fetched_nodes = parsed.nodes;
                        dialog.skipped_unsupported = skipped;
                        dialog.fetched = true;
                        dialog.notice = Some(if skipped > 0 {
                            t!(
                                "network.subscriptionFetchedWithSkipped",
                                count = count,
                                skipped = skipped
                            )
                            .to_string()
                        } else {
                            t!("network.subscriptionFetched", count = count).to_string()
                        });
                    }
                    Err(error) => {
                        dialog.error = Some(error.to_string());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(in crate::features) fn save_proxy_subscription_dialog(
        &mut self,
        completion: FormSaveCompletion,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some(dialog) = self.tunnel_state.subscription_dialog().cloned() else {
            return false;
        };
        if dialog.loading {
            if let Some(active) = self.tunnel_state.subscription_dialog_mut() {
                active.error = Some(t!("network.subscriptionFetchingWait").to_string());
            }
            cx.notify();
            return false;
        }
        let name = dialog.name.trim().to_string();
        if name.is_empty() {
            if let Some(active) = self.tunnel_state.subscription_dialog_mut() {
                active.error = Some(t!("network.subscriptionNameRequired").to_string());
            }
            cx.notify();
            return false;
        }
        let final_url = if !dialog.url.expose_secret().trim().is_empty() {
            dialog.url.expose_secret().trim().to_string()
        } else if let Some(existing) = dialog.existing_url.as_ref() {
            existing.expose_secret().trim().to_string()
        } else {
            if let Some(active) = self.tunnel_state.subscription_dialog_mut() {
                active.error = Some(t!("network.subscriptionUrlRequired").to_string());
            }
            cx.notify();
            return false;
        };
        let Ok(auto_update_hours) = parse_subscription_auto_update_hours(&dialog.auto_update_hours)
        else {
            if let Some(active) = self.tunnel_state.subscription_dialog_mut() {
                active.error = Some(t!("network.subscriptionAutoUpdateInvalid").to_string());
            }
            cx.notify();
            return false;
        };

        let existing_sub = dialog.id.as_deref().and_then(|id| {
            self.tunnel_state
                .proxy_subscriptions()
                .iter()
                .find(|sub| sub.id == id)
                .cloned()
        });
        let sub_id = dialog.id.clone().unwrap_or_else(uuid);
        let group_id = dialog
            .group_id
            .clone()
            .filter(|id| self.tunnel_state.has_proxy_group(id));

        let next_subscription = ProxySubscription {
            id: sub_id.clone(),
            name: name.clone(),
            url: final_url.into(),
            group_id: group_id.clone(),
            last_updated_at: if dialog.fetched {
                Some(now_unix_secs())
            } else {
                existing_sub.as_ref().and_then(|sub| sub.last_updated_at)
            },
            last_fetched_count: if dialog.fetched {
                dialog.fetched_nodes.len()
            } else {
                existing_sub
                    .as_ref()
                    .map(|sub| sub.last_fetched_count)
                    .unwrap_or(0)
            },
            auto_update_hours,
            // A successful fetch in the dialog supersedes an earlier failure.
            last_update_error: if dialog.fetched {
                None
            } else {
                existing_sub
                    .as_ref()
                    .and_then(|sub| sub.last_update_error.clone())
            },
        };

        let next_subscriptions = self
            .tunnel_state
            .proxy_subscriptions_with_upsert(next_subscription);

        let (next_proxies, status_summary) = if dialog.fetched {
            let outcome = apply_subscription_selection(
                self.tunnel_state.proxies(),
                &sub_id,
                group_id.as_deref(),
                &dialog.fetched_nodes,
                &dialog.selected_keys,
            );
            let summary = t!(
                "network.subscriptionSelectionSaved",
                name = name.clone(),
                added = outcome.added_count,
                updated = outcome.updated_count,
                removed = outcome.removed_count
            )
            .to_string();
            (Some(outcome.proxies), summary)
        } else {
            (
                None,
                t!("network.subscriptionSaved", name = name.clone()).to_string(),
            )
        };

        let persisted_subs = next_subscriptions.clone();
        let persisted_proxies = next_proxies.clone();
        let submitted = self.submit_store_request(
            0,
            nyaterm_store::store_mutation(StoreDomain::Tunnels, move |store| {
                store.replace_proxy_subscriptions(&persisted_subs)?;
                if let Some(ref proxies) = persisted_proxies {
                    store.replace_proxies(proxies)?;
                }
                Ok(())
            }),
            move |this, event, cx| {
                let saved = event.outcome.is_ok();
                match event.outcome {
                    Ok(()) => {
                        if let Some(proxies) = next_proxies {
                            this.tunnel_state
                                .commit_proxies_and_subscriptions(proxies, next_subscriptions);
                        } else {
                            this.tunnel_state
                                .commit_proxy_subscriptions(next_subscriptions);
                        }
                        this.tunnel_state.set_subscription_dialog(None);
                        this.forget_text_inputs("network.proxy-sub.");
                        this.shell.set_status(status_summary);
                        this.settings
                            .update_store_status(this.shell.status().to_string(), true);
                    }
                    Err(error) => {
                        let msg = format!("failed to save subscription: {error}");
                        this.shell.set_status(msg.clone());
                        this.settings.update_store_status(msg.clone(), false);
                        if let Some(active) = this.tunnel_state.subscription_dialog_mut() {
                            active.error = Some(msg);
                        }
                    }
                }
                completion(saved, cx);
                cx.notify();
            },
            cx,
        );
        if !submitted {
            if let Some(active) = self.tunnel_state.subscription_dialog_mut() {
                active.error = Some(self.shell.status().to_string());
            }
            cx.notify();
        }
        submitted
    }

    /// Updates ONLY already-saved proxy nodes belonging to `subscription_id`.
    /// Unsaved nodes in the subscription are strictly skipped and never imported.
    pub(in crate::features) fn sync_proxy_subscription(
        &mut self,
        subscription_id: String,
        cx: &mut Context<Self>,
    ) {
        self.update_proxy_subscription(subscription_id, SubscriptionUpdateTrigger::Manual, cx);
    }

    /// Subscriptions whose background refresh is due at `now` (Unix seconds).
    /// `attempts` is the process-wide record of automatic attempts, kept by the
    /// desktop controller because every window holds its own catalog copy.
    pub(crate) fn due_proxy_subscription_auto_updates(
        &self,
        attempts: &HashMap<String, i64>,
        now: i64,
    ) -> Vec<String> {
        self.tunnel_state
            .proxy_subscriptions()
            .iter()
            .filter(|sub| !self.tunnel_state.is_subscription_syncing(&sub.id))
            .filter(|sub| subscription_auto_update_due(sub, attempts.get(&sub.id).copied(), now))
            .map(|sub| sub.id.clone())
            .collect()
    }

    /// The same update as the card's refresh button, but it leaves the status
    /// bar alone: a failure is shown only on the subscription card.
    pub(crate) fn start_proxy_subscription_auto_update(
        &mut self,
        subscription_id: String,
        cx: &mut Context<Self>,
    ) {
        self.update_proxy_subscription(subscription_id, SubscriptionUpdateTrigger::Automatic, cx);
    }

    fn update_proxy_subscription(
        &mut self,
        subscription_id: String,
        trigger: SubscriptionUpdateTrigger,
        cx: &mut Context<Self>,
    ) {
        let Some(subscription) = self
            .tunnel_state
            .proxy_subscriptions()
            .iter()
            .find(|sub| sub.id == subscription_id)
            .cloned()
        else {
            return;
        };
        if !self.tunnel_state.begin_subscription_sync(&subscription_id) {
            return;
        }
        let manual = trigger == SubscriptionUpdateTrigger::Manual;
        let target_url = subscription.url.expose_secret().to_string();
        let sub_name = subscription.name.clone();
        if manual {
            self.shell.set_status(
                t!("network.subscriptionUpdating", name = sub_name.clone()).to_string(),
            );
        }
        cx.notify();

        cx.spawn(async move |this, cx| {
            let fetched = cx
                .background_executor()
                .spawn(async move {
                    let body = fetch_proxy_subscription_blocking(&target_url)?;
                    parse_subscription_content(&body).map_err(anyhow::Error::from)
                })
                .await;

            let _ = this.update(cx, |app, cx| {
                match fetched {
                    Ok(parsed) => app.save_proxy_subscription_update(
                        subscription_id,
                        sub_name,
                        parsed.nodes,
                        manual,
                        cx,
                    ),
                    Err(error) => app.record_proxy_subscription_update_failure(
                        subscription_id,
                        sub_name,
                        error.to_string(),
                        manual,
                        cx,
                    ),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn save_proxy_subscription_update(
        &mut self,
        subscription_id: String,
        sub_name: String,
        fetched_nodes: Vec<ParsedProxyNode>,
        manual: bool,
        cx: &mut Context<Self>,
    ) {
        // Re-read the subscription: it may have been edited or deleted while the
        // fetch was in flight.
        let Some(mut updated_sub) = self
            .tunnel_state
            .proxy_subscriptions()
            .iter()
            .find(|sub| sub.id == subscription_id)
            .cloned()
        else {
            self.tunnel_state.finish_subscription_sync(&subscription_id);
            return;
        };
        let outcome = sync_saved_subscription_nodes(
            self.tunnel_state.proxies(),
            &subscription_id,
            &fetched_nodes,
        );
        updated_sub.last_updated_at = Some(now_unix_secs());
        updated_sub.last_fetched_count = fetched_nodes.len();
        updated_sub.last_update_error = None;
        let next_subs = self
            .tunnel_state
            .proxy_subscriptions_with_upsert(updated_sub);
        // Leave the proxy catalog untouched when no node changed, so a routine
        // background check is not recorded as a configuration change.
        let next_proxies = (outcome.proxies.as_slice() != self.tunnel_state.proxies())
            .then_some(outcome.proxies);
        let summary = manual.then(|| {
            if outcome.missing_names.is_empty() {
                t!(
                    "network.subscriptionSynced",
                    name = sub_name.clone(),
                    updated = outcome.updated_count,
                    unchanged = outcome.unchanged_count,
                    skipped = outcome.skipped_unselected
                )
                .to_string()
            } else {
                t!(
                    "network.subscriptionSyncedWithMissing",
                    name = sub_name.clone(),
                    updated = outcome.updated_count,
                    missing = outcome.missing_names.len(),
                    skipped = outcome.skipped_unselected
                )
                .to_string()
            }
        });

        let persisted_subs = next_subs.clone();
        let persisted_proxies = next_proxies.clone();
        let finish_id = subscription_id.clone();
        let submitted = self.submit_store_request(
            0,
            nyaterm_store::store_mutation(StoreDomain::Tunnels, move |store| {
                store.replace_proxy_subscriptions(&persisted_subs)?;
                if let Some(ref proxies) = persisted_proxies {
                    store.replace_proxies(proxies)?;
                }
                Ok(())
            }),
            move |this, event, cx| {
                this.tunnel_state.finish_subscription_sync(&finish_id);
                match event.outcome {
                    Ok(()) => {
                        if let Some(proxies) = next_proxies {
                            this.tunnel_state
                                .commit_proxies_and_subscriptions(proxies, next_subs);
                        } else {
                            this.tunnel_state.commit_proxy_subscriptions(next_subs);
                        }
                        if let Some(summary) = summary {
                            this.shell.set_status(summary);
                            this.settings
                                .update_store_status(this.shell.status().to_string(), true);
                        }
                    }
                    Err(error) => {
                        this.shell.set_status(format!(
                            "failed to save updated subscription nodes: {error}"
                        ));
                        this.settings
                            .update_store_status(this.shell.status().to_string(), false);
                    }
                }
                cx.notify();
            },
            cx,
        );
        if !submitted {
            self.tunnel_state.finish_subscription_sync(&subscription_id);
        }
    }

    fn record_proxy_subscription_update_failure(
        &mut self,
        subscription_id: String,
        sub_name: String,
        error: String,
        manual: bool,
        cx: &mut Context<Self>,
    ) {
        self.tunnel_state.finish_subscription_sync(&subscription_id);
        if manual {
            self.shell.set_status(
                t!(
                    "network.subscriptionUpdateFailed",
                    name = sub_name,
                    error = error.clone()
                )
                .to_string(),
            );
            self.settings
                .update_store_status(self.shell.status().to_string(), false);
        }
        // Keep the reason with the subscription so its card shows it in every
        // window; repeated identical failures need no further write.
        let Some(mut failed) = self
            .tunnel_state
            .proxy_subscriptions()
            .iter()
            .find(|sub| sub.id == subscription_id)
            .cloned()
        else {
            return;
        };
        if failed.last_update_error.as_deref() == Some(error.as_str()) {
            return;
        }
        failed.last_update_error = Some(error);
        let next_subs = self.tunnel_state.proxy_subscriptions_with_upsert(failed);
        let persisted_subs = next_subs.clone();
        self.submit_store_request(
            0,
            nyaterm_store::store_mutation(StoreDomain::Tunnels, move |store| {
                store.replace_proxy_subscriptions(&persisted_subs)
            }),
            move |this, event, cx| {
                if event.outcome.is_ok() {
                    this.tunnel_state.commit_proxy_subscriptions(next_subs);
                    cx.notify();
                }
            },
            cx,
        );
    }

    pub(in crate::features) fn open_proxy_subscription_delete_confirm(
        &mut self,
        subscription_id: String,
        name: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let title = t!("network.deleteSubscriptionTitle").to_string();
        let message = t!("network.deleteSubscriptionMessage", name = name.clone()).to_string();
        self.open_confirm_dialog(
            (
                title,
                message,
                t!("common.delete").to_string(),
                true,
                move |this: &mut NyaTermApp, _, cx| {
                    this.delete_proxy_subscription(subscription_id.clone(), name.clone(), cx);
                    true
                },
            ),
            window,
            cx,
        );
    }

    fn delete_proxy_subscription(
        &mut self,
        subscription_id: String,
        name: String,
        cx: &mut Context<Self>,
    ) {
        let (next_subs, next_proxies, deleted) = self
            .tunnel_state
            .proxy_subscriptions_without(&subscription_id);
        if !deleted {
            return;
        }
        let persisted_subs = next_subs.clone();
        let persisted_proxies = next_proxies.clone();
        self.submit_store_request(
            0,
            nyaterm_store::store_mutation(StoreDomain::Tunnels, move |store| {
                store.replace_proxy_subscriptions(&persisted_subs)?;
                store.replace_proxies(&persisted_proxies)
            }),
            move |this, event, cx| {
                match event.outcome {
                    Ok(()) => {
                        this.tunnel_state
                            .commit_proxies_and_subscriptions(next_proxies, next_subs);
                        this.shell
                            .set_status(t!("network.subscriptionDeleted", name = name).to_string());
                        this.settings
                            .update_store_status(this.shell.status().to_string(), true);
                    }
                    Err(error) => {
                        this.shell
                            .set_status(format!("failed to delete subscription: {error}"));
                        this.settings
                            .update_store_status(this.shell.status().to_string(), false);
                    }
                }
                cx.notify();
            },
            cx,
        );
    }

    pub(in crate::features) fn test_saved_proxy_latency(
        &mut self,
        proxy_id: String,
        cx: &mut Context<Self>,
    ) {
        let Some(proxy) = self
            .tunnel_state
            .proxies()
            .iter()
            .find(|item| item.id == proxy_id)
            .cloned()
        else {
            return;
        };
        if proxy.protocol == "proxycommand" {
            return;
        }
        let target = ProxyLatencyTarget {
            key: proxy.id.clone(),
            protocol: proxy.protocol,
            host: proxy.host,
            port: proxy.port,
            username: proxy.username,
            password: proxy.password,
            node_options: proxy.node_options,
        };
        self.start_saved_proxy_latency_probes(vec![target], false, cx);
    }

    pub(in crate::features) fn test_all_saved_proxies_latency(&mut self, cx: &mut Context<Self>) {
        if self.tunnel_state.is_testing_all_proxies() {
            return;
        }
        let targets: Vec<ProxyLatencyTarget> = self
            .tunnel_state
            .proxies()
            .iter()
            .filter(|proxy| proxy.protocol != "proxycommand")
            .map(|proxy| ProxyLatencyTarget {
                key: proxy.id.clone(),
                protocol: proxy.protocol.clone(),
                host: proxy.host.clone(),
                port: proxy.port,
                username: proxy.username.clone(),
                password: proxy.password.clone(),
                node_options: proxy.node_options.clone(),
            })
            .collect();
        if targets.is_empty() {
            return;
        }
        self.start_saved_proxy_latency_probes(targets, true, cx);
    }

    fn start_saved_proxy_latency_probes(
        &mut self,
        targets: Vec<ProxyLatencyTarget>,
        batch_all: bool,
        cx: &mut Context<Self>,
    ) {
        let ids: Vec<String> = targets.iter().map(|t| t.key.clone()).collect();
        let generation = self.tunnel_state.begin_proxy_latency_test(&ids, batch_all);
        cx.notify();

        let (tx, mut rx) = unbounded::<(String, ProxyLatencyResult)>();
        let bg = cx.background_executor().spawn(async move {
            probe_proxy_latencies_blocking(targets, PROXY_LATENCY_TIMEOUT, move |key, outcome| {
                let _ = tx.unbounded_send((key, outcome));
            });
        });

        cx.spawn(async move |this, cx| {
            while let Some((key, outcome)) = rx.next().await {
                let state = match outcome {
                    ProxyLatencyResult::Reachable { latency_ms } => {
                        ProxyLatencyState::Reachable(latency_ms)
                    }
                    ProxyLatencyResult::Failed { reason } => ProxyLatencyState::Failed(reason),
                };
                let _ = this.update(cx, |app, cx| {
                    app.tunnel_state
                        .set_proxy_latency_result(generation, key, state);
                    cx.notify();
                });
            }
            bg.await;
            let _ = this.update(cx, |app, cx| {
                app.tunnel_state.finish_proxy_latency_test(generation);
                cx.notify();
            });
        })
        .detach();
    }

    pub(in crate::features) fn test_subscription_dialog_nodes_latency(
        &mut self,
        cx: &mut Context<Self>,
    ) {
        let Some(dialog) = self.tunnel_state.subscription_dialog_mut() else {
            return;
        };
        if dialog.loading || dialog.testing_latency || dialog.fetched_nodes.is_empty() {
            return;
        }
        let query = dialog.search.trim().to_ascii_lowercase();
        let targets: Vec<ProxyLatencyTarget> = dialog
            .fetched_nodes
            .iter()
            .filter(|node| {
                query.is_empty()
                    || node.name.to_ascii_lowercase().contains(&query)
                    || node.host.to_ascii_lowercase().contains(&query)
                    || node.protocol.to_ascii_lowercase().contains(&query)
            })
            .map(|node| ProxyLatencyTarget {
                key: node.source_key.clone(),
                protocol: node.protocol.clone(),
                host: node.host.clone(),
                port: node.port,
                username: node.username.clone(),
                password: node.password.clone(),
                node_options: node.node_options.clone(),
            })
            .collect();
        if targets.is_empty() {
            return;
        }

        dialog.latency_generation = dialog.latency_generation.wrapping_add(1).max(1);
        let generation = dialog.latency_generation;
        dialog.testing_latency = true;
        for target in &targets {
            dialog
                .latencies
                .insert(target.key.clone(), ProxyLatencyState::Testing);
        }
        cx.notify();

        let (tx, mut rx) = unbounded::<(String, ProxyLatencyResult)>();
        let bg = cx.background_executor().spawn(async move {
            probe_proxy_latencies_blocking(targets, PROXY_LATENCY_TIMEOUT, move |key, outcome| {
                let _ = tx.unbounded_send((key, outcome));
            });
        });

        cx.spawn(async move |this, cx| {
            while let Some((key, outcome)) = rx.next().await {
                let state = match outcome {
                    ProxyLatencyResult::Reachable { latency_ms } => {
                        ProxyLatencyState::Reachable(latency_ms)
                    }
                    ProxyLatencyResult::Failed { reason } => ProxyLatencyState::Failed(reason),
                };
                let _ = this.update(cx, |app, cx| {
                    let Some(dialog) = app.tunnel_state.subscription_dialog_mut() else {
                        return;
                    };
                    if dialog.latency_generation == generation {
                        dialog.latencies.insert(key, state);
                        cx.notify();
                    }
                });
            }
            bg.await;
            let _ = this.update(cx, |app, cx| {
                let Some(dialog) = app.tunnel_state.subscription_dialog_mut() else {
                    return;
                };
                if dialog.latency_generation == generation {
                    dialog.testing_latency = false;
                    for value in dialog.latencies.values_mut() {
                        if matches!(value, ProxyLatencyState::Testing) {
                            *value = ProxyLatencyState::Failed("failed".to_string());
                        }
                    }
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(in crate::features) fn sort_subscription_nodes_by_latency(
        &mut self,
        cx: &mut Context<Self>,
    ) {
        let Some(dialog) = self.tunnel_state.subscription_dialog_mut() else {
            return;
        };
        if dialog.latencies.is_empty() {
            return;
        }
        let latencies = dialog.latencies.clone();
        dialog
            .fetched_nodes
            .sort_by_key(|node| match latencies.get(&node.source_key) {
                Some(ProxyLatencyState::Reachable(ms)) => (0u8, *ms),
                Some(ProxyLatencyState::Testing) => (1u8, u64::MAX),
                None => (2u8, u64::MAX),
                Some(ProxyLatencyState::Failed(_)) => (3u8, u64::MAX),
            });
        cx.notify();
    }
}
