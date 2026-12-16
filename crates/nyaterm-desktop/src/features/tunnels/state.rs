use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use futures::channel::mpsc::{UnboundedReceiver, UnboundedSender, unbounded};

use nyaterm_core::{ProxyConfig, ProxyGroup, ProxySubscription, TunnelConfig, TunnelGroup, uuid};
use nyaterm_transport::{SshTunnelInfo, SshTunnelManager, SshTunnelStatus};

use super::batch::{
    TunnelBatchAction, TunnelBatchBegin, TunnelBatchCoordinator, TunnelBatchDispatch,
    TunnelBatchMember, TunnelBatchProgress, TunnelBatchReport, TunnelRuntimeState,
};
use crate::features::formatting::tunnel_name;
use crate::features::runtime_jobs::TunnelEvent;
use crate::models::{ProxyLatencyState, ProxySubscriptionDialogState};

pub(in crate::features) struct TunnelFeatureState {
    catalog: TunnelCatalogState,
    manager: Arc<SshTunnelManager>,
    tx: UnboundedSender<TunnelEvent>,
    /// Taken once by `NyaTermApp::start_tunnel_event_drain`, which owns
    /// delivery from then on. `None` afterwards, so a second start is a no-op.
    rx: Option<UnboundedReceiver<TunnelEvent>>,
    pending: Vec<String>,
    batches: TunnelBatchCoordinator,
    syncing_subscriptions: HashSet<String>,
    subscription_dialog: Option<ProxySubscriptionDialogState>,
    proxy_latencies: HashMap<String, ProxyLatencyState>,
    proxy_latency_generations: HashMap<String, u64>,
    proxy_latency_next_gen: u64,
    proxy_latency_batch_gen: Option<u64>,
}

pub(in crate::features) struct TunnelCatalogState {
    tunnels: Vec<TunnelConfig>,
    tunnel_groups: Vec<TunnelGroup>,
    proxies: Vec<ProxyConfig>,
    proxy_groups: Vec<ProxyGroup>,
    proxy_subscriptions: Vec<ProxySubscription>,
}

pub(in crate::features) struct TunnelGroupRemoval {
    groups: Vec<TunnelGroup>,
    tunnels: Vec<TunnelConfig>,
    deleted_tunnel_ids: Vec<String>,
}

impl TunnelGroupRemoval {
    pub(in crate::features) fn groups(&self) -> &[TunnelGroup] {
        &self.groups
    }

    pub(in crate::features) fn tunnels(&self) -> &[TunnelConfig] {
        &self.tunnels
    }
}

pub(in crate::features) struct ProxyGroupRemoval {
    groups: Vec<ProxyGroup>,
    proxies: Vec<ProxyConfig>,
    deleted_proxy_ids: Vec<String>,
}

impl ProxyGroupRemoval {
    pub(in crate::features) fn groups(&self) -> &[ProxyGroup] {
        &self.groups
    }

    pub(in crate::features) fn proxies(&self) -> &[ProxyConfig] {
        &self.proxies
    }
}

impl TunnelCatalogState {
    pub(in crate::features) fn new(
        tunnels: Vec<TunnelConfig>,
        tunnel_groups: Vec<TunnelGroup>,
        proxies: Vec<ProxyConfig>,
        proxy_groups: Vec<ProxyGroup>,
        proxy_subscriptions: Vec<ProxySubscription>,
    ) -> Self {
        Self {
            tunnels,
            tunnel_groups,
            proxies,
            proxy_groups,
            proxy_subscriptions,
        }
    }
}

impl TunnelFeatureState {
    pub(in crate::features) fn new(catalog: TunnelCatalogState) -> Self {
        let (tx, rx) = unbounded();
        Self {
            catalog,
            manager: Arc::new(SshTunnelManager::new()),
            tx,
            rx: Some(rx),
            pending: Vec::new(),
            batches: TunnelBatchCoordinator::default(),
            syncing_subscriptions: HashSet::new(),
            subscription_dialog: None,
            proxy_latencies: HashMap::new(),
            proxy_latency_generations: HashMap::new(),
            proxy_latency_next_gen: 0,
            proxy_latency_batch_gen: None,
        }
    }

    pub(in crate::features) fn job_sender(&self) -> UnboundedSender<TunnelEvent> {
        self.tx.clone()
    }

    pub(in crate::features) fn tunnels(&self) -> &[TunnelConfig] {
        &self.catalog.tunnels
    }

    pub(in crate::features) fn tunnel_groups(&self) -> &[TunnelGroup] {
        &self.catalog.tunnel_groups
    }

    pub(in crate::features) fn proxies(&self) -> &[ProxyConfig] {
        &self.catalog.proxies
    }

    pub(in crate::features) fn proxy_groups(&self) -> &[ProxyGroup] {
        &self.catalog.proxy_groups
    }

    pub(in crate::features) fn proxy_subscriptions(&self) -> &[ProxySubscription] {
        &self.catalog.proxy_subscriptions
    }

    pub(in crate::features) fn subscription_name(&self, subscription_id: &str) -> Option<&str> {
        self.catalog
            .proxy_subscriptions
            .iter()
            .find(|sub| sub.id == subscription_id)
            .map(|sub| sub.name.as_str())
    }

    pub(in crate::features) fn saved_node_keys_for_subscription(
        &self,
        subscription_id: &str,
    ) -> HashSet<String> {
        self.catalog
            .proxies
            .iter()
            .filter(|proxy| proxy.subscription_id.as_deref() == Some(subscription_id))
            .map(|proxy| {
                proxy
                    .subscription_node_key
                    .clone()
                    .unwrap_or_else(|| proxy.name.clone())
            })
            .collect()
    }

    pub(in crate::features) fn saved_count_for_subscription(&self, subscription_id: &str) -> usize {
        self.catalog
            .proxies
            .iter()
            .filter(|proxy| proxy.subscription_id.as_deref() == Some(subscription_id))
            .count()
    }

    pub(in crate::features) fn is_subscription_syncing(&self, subscription_id: &str) -> bool {
        self.syncing_subscriptions.contains(subscription_id)
    }

    pub(in crate::features) fn begin_subscription_sync(&mut self, subscription_id: &str) -> bool {
        self.syncing_subscriptions
            .insert(subscription_id.to_string())
    }

    pub(in crate::features) fn finish_subscription_sync(&mut self, subscription_id: &str) {
        self.syncing_subscriptions.remove(subscription_id);
    }

    pub(in crate::features) fn subscription_dialog(&self) -> Option<&ProxySubscriptionDialogState> {
        self.subscription_dialog.as_ref()
    }

    pub(in crate::features) fn subscription_dialog_mut(
        &mut self,
    ) -> Option<&mut ProxySubscriptionDialogState> {
        self.subscription_dialog.as_mut()
    }

    pub(in crate::features) fn set_subscription_dialog(
        &mut self,
        dialog: Option<ProxySubscriptionDialogState>,
    ) {
        self.subscription_dialog = dialog;
    }

    pub(in crate::features) fn proxy_latency(&self, proxy_id: &str) -> Option<&ProxyLatencyState> {
        self.proxy_latencies.get(proxy_id)
    }

    pub(in crate::features) fn is_testing_all_proxies(&self) -> bool {
        self.proxy_latency_batch_gen.is_some()
    }

    pub(in crate::features) fn begin_proxy_latency_test(
        &mut self,
        proxy_ids: &[String],
        batch_all: bool,
    ) -> u64 {
        self.proxy_latency_next_gen = self.proxy_latency_next_gen.wrapping_add(1).max(1);
        let next_gen = self.proxy_latency_next_gen;
        if batch_all {
            self.proxy_latency_batch_gen = Some(next_gen);
        }
        for id in proxy_ids {
            self.proxy_latency_generations.insert(id.clone(), next_gen);
            self.proxy_latencies
                .insert(id.clone(), ProxyLatencyState::Testing);
        }
        next_gen
    }

    pub(in crate::features) fn set_proxy_latency_result(
        &mut self,
        generation: u64,
        proxy_id: String,
        state: ProxyLatencyState,
    ) {
        if self.proxy_latency_generations.get(&proxy_id).copied() == Some(generation) {
            self.proxy_latencies.insert(proxy_id, state);
        }
    }

    pub(in crate::features) fn finish_proxy_latency_test(&mut self, generation: u64) {
        if self.proxy_latency_batch_gen == Some(generation) {
            self.proxy_latency_batch_gen = None;
        }
        for (proxy_id, entry_gen) in &self.proxy_latency_generations {
            if *entry_gen == generation
                && matches!(
                    self.proxy_latencies.get(proxy_id),
                    Some(ProxyLatencyState::Testing)
                )
            {
                self.proxy_latencies.insert(
                    proxy_id.clone(),
                    ProxyLatencyState::Failed("failed".to_string()),
                );
            }
        }
    }

    pub(in crate::features) fn proxy_subscriptions_with_upsert(
        &self,
        subscription: ProxySubscription,
    ) -> Vec<ProxySubscription> {
        let mut subscriptions = self.catalog.proxy_subscriptions.clone();
        if let Some(existing) = subscriptions
            .iter_mut()
            .find(|existing| existing.id == subscription.id)
        {
            *existing = subscription;
        } else {
            subscriptions.push(subscription);
        }
        subscriptions
    }

    pub(in crate::features) fn proxy_subscriptions_without(
        &self,
        subscription_id: &str,
    ) -> (Vec<ProxySubscription>, Vec<ProxyConfig>, bool) {
        let mut subscriptions = self.catalog.proxy_subscriptions.clone();
        let before = subscriptions.len();
        subscriptions.retain(|sub| sub.id != subscription_id);
        let deleted = subscriptions.len() != before;
        let mut proxies = self.catalog.proxies.clone();
        for proxy in &mut proxies {
            if proxy.subscription_id.as_deref() == Some(subscription_id) {
                proxy.subscription_id = None;
                proxy.subscription_node_key = None;
                proxy.subscription_custom_name = None;
            }
        }
        (subscriptions, proxies, deleted)
    }

    pub(in crate::features) fn commit_proxy_subscriptions(
        &mut self,
        subscriptions: Vec<ProxySubscription>,
    ) {
        self.catalog.proxy_subscriptions = subscriptions;
    }

    pub(in crate::features) fn commit_proxies_and_subscriptions(
        &mut self,
        proxies: Vec<ProxyConfig>,
        subscriptions: Vec<ProxySubscription>,
    ) {
        self.catalog.proxies = proxies;
        self.catalog.proxy_subscriptions = subscriptions;
    }

    pub(in crate::features) fn replace_loaded_catalog(
        &mut self,
        tunnels: Vec<TunnelConfig>,
        tunnel_groups: Vec<TunnelGroup>,
        proxies: Vec<ProxyConfig>,
        proxy_groups: Vec<ProxyGroup>,
        proxy_subscriptions: Vec<ProxySubscription>,
    ) {
        self.catalog = TunnelCatalogState::new(
            tunnels,
            tunnel_groups,
            proxies,
            proxy_groups,
            proxy_subscriptions,
        );
    }

    pub(in crate::features) fn has_tunnel_group(&self, group_id: &str) -> bool {
        self.catalog
            .tunnel_groups
            .iter()
            .any(|group| group.id == group_id)
    }

    pub(in crate::features) fn has_proxy_group(&self, group_id: &str) -> bool {
        self.catalog
            .proxy_groups
            .iter()
            .any(|group| group.id == group_id)
    }

    pub(in crate::features) fn tunnels_moved_to_group(
        &self,
        tunnel_id: &str,
        group_id: Option<String>,
    ) -> Option<Vec<TunnelConfig>> {
        let mut tunnels = self.catalog.tunnels.clone();
        tunnels
            .iter_mut()
            .find(|tunnel| tunnel.id == tunnel_id)?
            .group_id = group_id;
        Some(tunnels)
    }

    pub(in crate::features) fn proxies_moved_to_group(
        &self,
        proxy_id: &str,
        group_id: Option<String>,
    ) -> Option<Vec<ProxyConfig>> {
        let mut proxies = self.catalog.proxies.clone();
        proxies
            .iter_mut()
            .find(|proxy| proxy.id == proxy_id)?
            .group_id = group_id;
        Some(proxies)
    }

    pub(in crate::features) fn tunnels_without(
        &self,
        tunnel_id: &str,
    ) -> (Vec<TunnelConfig>, bool) {
        let mut tunnels = self.catalog.tunnels.clone();
        let before = tunnels.len();
        tunnels.retain(|tunnel| tunnel.id != tunnel_id);
        let deleted = tunnels.len() != before;
        (tunnels, deleted)
    }

    pub(in crate::features) fn proxies_without(&self, proxy_id: &str) -> (Vec<ProxyConfig>, bool) {
        let mut proxies = self.catalog.proxies.clone();
        let before = proxies.len();
        proxies.retain(|proxy| proxy.id != proxy_id);
        let deleted = proxies.len() != before;
        (proxies, deleted)
    }

    pub(in crate::features) fn tunnels_with_upsert(
        &self,
        tunnel: TunnelConfig,
    ) -> Vec<TunnelConfig> {
        let mut tunnels = self.catalog.tunnels.clone();
        if let Some(existing) = tunnels.iter_mut().find(|existing| existing.id == tunnel.id) {
            *existing = tunnel;
        } else {
            tunnels.push(tunnel);
        }
        tunnels
    }

    pub(in crate::features) fn proxies_with_upsert(&self, proxy: ProxyConfig) -> Vec<ProxyConfig> {
        let mut proxies = self.catalog.proxies.clone();
        if let Some(existing) = proxies.iter_mut().find(|existing| existing.id == proxy.id) {
            *existing = proxy;
        } else {
            proxies.push(proxy);
        }
        proxies
    }

    pub(in crate::features) fn tunnel_groups_with_upsert(
        &self,
        group_id: Option<&str>,
        name: String,
    ) -> Option<Vec<TunnelGroup>> {
        let mut groups = self.catalog.tunnel_groups.clone();
        if let Some(group_id) = group_id {
            groups.iter_mut().find(|group| group.id == group_id)?.name = name;
        } else {
            groups.push(TunnelGroup {
                id: uuid(),
                name,
                sort_order: groups.len() as u32,
            });
        }
        Some(groups)
    }

    pub(in crate::features) fn proxy_groups_with_upsert(
        &self,
        group_id: Option<&str>,
        name: String,
    ) -> Option<Vec<ProxyGroup>> {
        let mut groups = self.catalog.proxy_groups.clone();
        if let Some(group_id) = group_id {
            groups.iter_mut().find(|group| group.id == group_id)?.name = name;
        } else {
            groups.push(ProxyGroup {
                id: uuid(),
                name,
                sort_order: groups.len() as u32,
            });
        }
        Some(groups)
    }

    pub(in crate::features) fn without_tunnel_group(&self, group_id: &str) -> TunnelGroupRemoval {
        let deleted_tunnel_ids = self
            .catalog
            .tunnels
            .iter()
            .filter(|tunnel| tunnel.group_id.as_deref() == Some(group_id))
            .map(|tunnel| tunnel.id.clone())
            .collect();
        let groups = self
            .catalog
            .tunnel_groups
            .iter()
            .filter(|group| group.id != group_id)
            .cloned()
            .collect();
        let tunnels = self
            .catalog
            .tunnels
            .iter()
            .filter(|tunnel| tunnel.group_id.as_deref() != Some(group_id))
            .cloned()
            .collect();
        TunnelGroupRemoval {
            groups,
            tunnels,
            deleted_tunnel_ids,
        }
    }

    pub(in crate::features) fn without_proxy_group(&self, group_id: &str) -> ProxyGroupRemoval {
        let deleted_proxy_ids = self
            .catalog
            .proxies
            .iter()
            .filter(|proxy| proxy.group_id.as_deref() == Some(group_id))
            .map(|proxy| proxy.id.clone())
            .collect();
        let groups = self
            .catalog
            .proxy_groups
            .iter()
            .filter(|group| group.id != group_id)
            .cloned()
            .collect();
        let proxies = self
            .catalog
            .proxies
            .iter()
            .filter(|proxy| proxy.group_id.as_deref() != Some(group_id))
            .cloned()
            .collect();
        ProxyGroupRemoval {
            groups,
            proxies,
            deleted_proxy_ids,
        }
    }

    pub(in crate::features) fn commit_tunnels(&mut self, tunnels: Vec<TunnelConfig>) {
        self.catalog.tunnels = tunnels;
    }

    pub(in crate::features) fn commit_proxies(&mut self, proxies: Vec<ProxyConfig>) {
        self.catalog.proxies = proxies;
    }

    pub(in crate::features) fn commit_tunnel_groups(&mut self, groups: Vec<TunnelGroup>) {
        self.catalog.tunnel_groups = groups;
    }

    pub(in crate::features) fn commit_proxy_groups(&mut self, groups: Vec<ProxyGroup>) {
        self.catalog.proxy_groups = groups;
    }

    pub(in crate::features) fn commit_tunnel_group_removal(
        &mut self,
        removal: TunnelGroupRemoval,
    ) -> Vec<String> {
        self.catalog.tunnel_groups = removal.groups;
        self.catalog.tunnels = removal.tunnels;
        removal.deleted_tunnel_ids
    }

    pub(in crate::features) fn commit_proxy_group_removal(
        &mut self,
        removal: ProxyGroupRemoval,
    ) -> Vec<String> {
        self.catalog.proxy_groups = removal.groups;
        self.catalog.proxies = removal.proxies;
        removal.deleted_proxy_ids
    }

    pub(in crate::features) fn tunnel_snapshots(&self) -> Vec<(SshTunnelInfo, SshTunnelStatus)> {
        self.manager.snapshots().unwrap_or_default()
    }

    pub(in crate::features) fn open_count(&self) -> usize {
        self.manager
            .list()
            .map(|tunnels| tunnels.len())
            .unwrap_or(0)
    }

    pub(in crate::features) fn is_open(&self, tunnel_id: &str) -> bool {
        self.manager.is_active(tunnel_id).unwrap_or(false)
    }

    pub(in crate::features) fn close_now(&self, tunnel_id: &str) -> anyhow::Result<()> {
        self.manager.close(tunnel_id)
    }

    pub(in crate::features) fn manager_for_job(&self) -> Arc<SshTunnelManager> {
        Arc::clone(&self.manager)
    }

    pub(in crate::features) fn is_pending(&self, tunnel_id: &str) -> bool {
        self.pending.iter().any(|id| id == tunnel_id)
    }

    pub(in crate::features) fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub(in crate::features) fn begin_job(&mut self, tunnel_id: String) -> bool {
        if self.is_pending(&tunnel_id) {
            return false;
        }
        self.pending.push(tunnel_id);
        true
    }

    pub(in crate::features) fn finish_job(&mut self, tunnel_id: &str) {
        self.pending.retain(|id| id != tunnel_id);
    }

    pub(in crate::features) fn take_event_receiver(
        &mut self,
    ) -> Option<UnboundedReceiver<TunnelEvent>> {
        self.rx.take()
    }

    pub(in crate::features) fn has_tunnel(&self, tunnel_id: &str) -> bool {
        self.catalog
            .tunnels
            .iter()
            .any(|tunnel| tunnel.id == tunnel_id)
    }

    pub(in crate::features) fn tunnel(&self, tunnel_id: &str) -> Option<&TunnelConfig> {
        self.catalog
            .tunnels
            .iter()
            .find(|tunnel| tunnel.id == tunnel_id)
    }

    fn runtime_state(
        manager: &SshTunnelManager,
        pending: &[String],
        tunnel_id: &str,
    ) -> TunnelRuntimeState {
        if pending.iter().any(|id| id == tunnel_id) {
            TunnelRuntimeState::Pending
        } else if manager.is_active(tunnel_id).unwrap_or(false) {
            TunnelRuntimeState::Open
        } else {
            TunnelRuntimeState::Closed
        }
    }

    pub(in crate::features) fn batch_progress(
        &self,
        group_id: &str,
    ) -> Option<TunnelBatchProgress> {
        self.batches.progress(group_id)
    }

    /// Begin a batch over the tunnels whose `group_id` is exactly `group_id`.
    /// Tunnels that merely share an SSH connection with the group are never
    /// included.
    pub(in crate::features) fn begin_group_batch(
        &mut self,
        group_id: &str,
        action: TunnelBatchAction,
    ) -> TunnelBatchBegin {
        let members = self
            .catalog
            .tunnels
            .iter()
            .filter(|tunnel| tunnel.group_id.as_deref() == Some(group_id))
            .map(|tunnel| TunnelBatchMember {
                id: tunnel.id.clone(),
                name: tunnel_name(tunnel),
            })
            .collect();
        let Self {
            batches,
            manager,
            pending,
            ..
        } = self;
        batches.begin(group_id, action, members, |id| {
            Self::runtime_state(manager, pending, id)
        })
    }

    pub(in crate::features) fn cancel_group_batch(&mut self, group_id: &str) -> bool {
        self.batches.cancel_group(group_id)
    }

    pub(in crate::features) fn next_batch_dispatches(&mut self) -> Vec<TunnelBatchDispatch> {
        let Self {
            batches,
            manager,
            pending,
            ..
        } = self;
        batches.next_dispatches(|id| Self::runtime_state(manager, pending, id))
    }

    pub(in crate::features) fn record_batch_dispatch_rejected(
        &mut self,
        tunnel_id: &str,
        error: String,
    ) {
        self.batches.record_dispatch_rejected(tunnel_id, error);
    }

    /// Feed a finished job to the batches. Call after `finish_job` so the
    /// tunnel's post-job state is observed. Returns whether a batch owned it.
    pub(in crate::features) fn record_batch_job_finished(
        &mut self,
        tunnel_id: &str,
        outcome: Result<(), &str>,
    ) -> bool {
        let state_after = Self::runtime_state(&self.manager, &self.pending, tunnel_id);
        self.batches.job_finished(tunnel_id, outcome, state_after)
    }

    pub(in crate::features) fn take_completed_batches(&mut self) -> Vec<TunnelBatchReport> {
        self.batches.take_completed()
    }
}

#[cfg(test)]
mod tests {
    use nyaterm_core::{ProxyConfig, ProxyGroup, TunnelConfig, TunnelGroup};

    use crate::features::runtime_jobs::TunnelEvent;

    use super::{TunnelCatalogState, TunnelFeatureState};

    #[test]
    fn tunnel_state_owns_job_channel_and_pending_lifecycle() {
        let mut tunnels = TunnelFeatureState::new(TunnelCatalogState::new(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ));
        assert!(tunnels.begin_job("tunnel-1".to_string()));
        assert!(!tunnels.begin_job("tunnel-1".to_string()));

        assert!(tunnels.is_pending("tunnel-1"));
        assert_eq!(tunnels.pending_count(), 1);

        let mut rx = tunnels
            .take_event_receiver()
            .expect("tunnel events should be owned by the state");
        tunnels
            .job_sender()
            .unbounded_send(TunnelEvent::JobFinished {
                tunnel_id: "tunnel-1".to_string(),
                result: Err("failed".to_string()),
            })
            .expect("tunnel event channel should stay connected");
        let event = rx.try_recv().expect("the tunnel event should be queued");
        let TunnelEvent::JobFinished { tunnel_id, .. } = event else {
            panic!("expected the job result");
        };
        tunnels.finish_job(&tunnel_id);

        assert_eq!(tunnels.pending_count(), 0);
        assert!(!tunnels.is_pending("tunnel-1"));
    }

    #[test]
    fn catalog_candidates_do_not_mutate_until_committed() {
        let mut tunnels = TunnelFeatureState::new(TunnelCatalogState::new(
            vec![TunnelConfig {
                id: "tunnel-1".to_string(),
                name: "Original tunnel".to_string(),
                group_id: Some("group-1".to_string()),
                ..TunnelConfig::default()
            }],
            vec![TunnelGroup {
                id: "group-1".to_string(),
                name: "Original group".to_string(),
                sort_order: 0,
            }],
            vec![ProxyConfig {
                id: "proxy-1".to_string(),
                name: "Original proxy".to_string(),
                group_id: Some("proxy-group-1".to_string()),
                ..ProxyConfig::default()
            }],
            vec![ProxyGroup {
                id: "proxy-group-1".to_string(),
                name: "Original proxy group".to_string(),
                sort_order: 0,
            }],
            Vec::new(),
        ));

        let moved = tunnels
            .tunnels_moved_to_group("tunnel-1", None)
            .expect("tunnel should exist");
        assert_eq!(tunnels.tunnels()[0].group_id.as_deref(), Some("group-1"));
        tunnels.commit_tunnels(moved);
        assert!(tunnels.tunnels()[0].group_id.is_none());

        let renamed = tunnels
            .proxy_groups_with_upsert(Some("proxy-group-1"), "Renamed proxy group".to_string())
            .expect("proxy group should exist");
        assert_eq!(tunnels.proxy_groups()[0].name, "Original proxy group");
        tunnels.commit_proxy_groups(renamed);
        assert_eq!(tunnels.proxy_groups()[0].name, "Renamed proxy group");
        assert!(
            tunnels
                .tunnel_groups_with_upsert(Some("missing"), "Ignored".to_string())
                .is_none()
        );
    }

    #[test]
    fn removing_groups_returns_and_commits_their_members_together() {
        let mut tunnels = TunnelFeatureState::new(TunnelCatalogState::new(
            vec![TunnelConfig {
                id: "tunnel-1".to_string(),
                group_id: Some("group-1".to_string()),
                ..TunnelConfig::default()
            }],
            vec![TunnelGroup {
                id: "group-1".to_string(),
                name: "Group".to_string(),
                sort_order: 0,
            }],
            vec![ProxyConfig {
                id: "proxy-1".to_string(),
                group_id: Some("proxy-group-1".to_string()),
                ..ProxyConfig::default()
            }],
            vec![ProxyGroup {
                id: "proxy-group-1".to_string(),
                name: "Proxy group".to_string(),
                sort_order: 0,
            }],
            Vec::new(),
        ));

        let removal = tunnels.without_tunnel_group("group-1");
        assert_eq!(removal.deleted_tunnel_ids, ["tunnel-1"]);
        assert_eq!(tunnels.tunnels().len(), 1);
        let deleted_tunnel_ids = tunnels.commit_tunnel_group_removal(removal);
        assert_eq!(deleted_tunnel_ids, ["tunnel-1"]);
        assert!(tunnels.tunnel_groups().is_empty());
        assert!(tunnels.tunnels().is_empty());

        let removal = tunnels.without_proxy_group("proxy-group-1");
        assert_eq!(removal.deleted_proxy_ids, ["proxy-1"]);
        let deleted_proxy_ids = tunnels.commit_proxy_group_removal(removal);
        assert_eq!(deleted_proxy_ids, ["proxy-1"]);
        assert!(tunnels.proxy_groups().is_empty());
        assert!(tunnels.proxies().is_empty());
    }

    #[test]
    fn group_batch_matches_only_target_group_even_when_sharing_ssh_connection() {
        use crate::features::tunnels::batch::{TunnelBatchAction, TunnelBatchBegin};

        let mut tunnels = TunnelFeatureState::new(TunnelCatalogState::new(
            vec![
                TunnelConfig {
                    id: "branch-a-db".to_string(),
                    name: "MySQL".to_string(),
                    group_id: Some("group-a".to_string()),
                    connection_id: Some("shared-ssh".to_string()),
                    ..TunnelConfig::default()
                },
                TunnelConfig {
                    id: "branch-b-db".to_string(),
                    name: "MySQL B".to_string(),
                    group_id: Some("group-b".to_string()),
                    connection_id: Some("shared-ssh".to_string()),
                    ..TunnelConfig::default()
                },
                TunnelConfig {
                    id: "ungrouped".to_string(),
                    name: "Ungrouped".to_string(),
                    group_id: None,
                    connection_id: Some("shared-ssh".to_string()),
                    ..TunnelConfig::default()
                },
            ],
            vec![
                TunnelGroup {
                    id: "group-a".to_string(),
                    name: "Branch A".to_string(),
                    sort_order: 0,
                },
                TunnelGroup {
                    id: "group-b".to_string(),
                    name: "Branch B".to_string(),
                    sort_order: 1,
                },
            ],
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ));

        assert_eq!(
            tunnels.begin_group_batch("group-a", TunnelBatchAction::Start),
            TunnelBatchBegin::Started
        );
        let dispatches = tunnels.next_batch_dispatches();
        assert_eq!(dispatches.len(), 1);
        assert_eq!(dispatches[0].tunnel_id, "branch-a-db");
        assert!(tunnels.batch_progress("group-b").is_none());
    }
}
