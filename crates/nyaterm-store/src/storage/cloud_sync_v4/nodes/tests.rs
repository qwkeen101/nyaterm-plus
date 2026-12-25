use nyaterm_core::sync_schema::keybindings::KeybindingPlatform;
use nyaterm_core::sync_schema::selection::{CloudSyncCategory, CloudSyncSelection};
use nyaterm_core::test_support::TestTempDir;
use nyaterm_core::{ProxyConfig, ProxySubscription};
use serde_json::{Value, json};

use crate::ConnectionStore;
use crate::storage::{PROXIES_TABLE, PROXY_PREFIX, SETTINGS_PROXY_SUBSCRIPTIONS};

fn node() -> ProxyConfig {
    serde_json::from_value(json!({
        "id":"node", "name":"Node", "protocol":"trojan", "host":"node.example", "port":443,
        "password":"fixture-node-secret", "subscription_id":"sub"
    }))
    .unwrap()
}

fn subscription() -> ProxySubscription {
    serde_json::from_value(json!({
        "id":"sub", "name":"Sub", "url":"https://sub.example/secret", "last_fetched_count":3
    }))
    .unwrap()
}

fn store(dir: &TestTempDir) -> ConnectionStore {
    let store = ConnectionStore::open(dir.path()).unwrap();
    store.save_master_password(Some("password")).unwrap();
    store.replace_proxies(&[node()]).unwrap();
    store
        .replace_proxy_subscriptions(&[subscription()])
        .unwrap();
    store
}

fn stored_node(store: &ConnectionStore) -> Value {
    store
        .list_raw_json_values_by_prefix(PROXIES_TABLE, PROXY_PREFIX)
        .unwrap()
        .remove(0)
}

#[test]
fn a_new_device_receives_usable_nodes_and_subscriptions() {
    let source_dir = TestTempDir::new("nyaterm-node-sync-source");
    let target_dir = TestTempDir::new("nyaterm-node-sync-target");
    let source = store(&source_dir);
    let target = ConnectionStore::open(target_dir.path()).unwrap();
    let snapshot = source.build_fixed_sync_snapshot("source", "test").unwrap();
    target
        .apply_fixed_sync_snapshot(&snapshot, "password")
        .unwrap();
    assert_eq!(target.list_proxies().unwrap(), vec![node()]);
    let received = target.list_proxy_subscriptions().unwrap();
    assert_eq!(received[0].url, subscription().url);
    assert_eq!(received[0].last_fetched_count, 0);
    assert_ne!(stored_node(&target)["password"], "fixture-node-secret");
}

#[test]
fn applying_a_rename_keeps_ciphertext_and_local_refresh_state() {
    let dir = TestTempDir::new("nyaterm-node-sync-rename");
    let store = store(&dir);
    let before = stored_node(&store);
    let mut snapshot = store.build_fixed_sync_snapshot("remote", "test").unwrap();
    for entity in ["proxies", "proxy_subscriptions"] {
        let mut records: Value = serde_json::from_str(&snapshot.entities[entity]).unwrap();
        records[0]["name"] = json!("Renamed");
        snapshot.entities.insert(entity.into(), records.to_string());
    }
    snapshot.recalculate_hash().unwrap();
    store
        .apply_fixed_sync_snapshot(&snapshot, "password")
        .unwrap();
    let after = stored_node(&store);
    assert_eq!(after["name"], "Renamed");
    assert_eq!(after["password"], before["password"]);
    let subscription = store.list_proxy_subscriptions().unwrap().remove(0);
    assert_eq!(subscription.name, "Renamed");
    assert_eq!(subscription.last_fetched_count, 3);
}

#[test]
fn a_snapshot_of_an_older_release_keeps_local_nodes_and_subscriptions() {
    let dir = TestTempDir::new("nyaterm-node-sync-older");
    let store = store(&dir);
    let mut snapshot = store.build_fixed_sync_snapshot("remote", "test").unwrap();
    snapshot
        .entities
        .insert("proxies".into(), json!([]).to_string());
    snapshot.entities.remove("proxy_subscriptions");
    snapshot.recalculate_hash().unwrap();
    store
        .apply_fixed_sync_snapshot(&snapshot, "password")
        .unwrap();
    assert_eq!(store.list_proxies().unwrap(), vec![node()]);
    assert_eq!(
        store.list_proxy_subscriptions().unwrap(),
        vec![subscription()]
    );
}

#[test]
fn saving_unchanged_records_is_not_an_edit_but_unreadable_secrets_are_an_error() {
    let dir = TestTempDir::new("nyaterm-node-sync-journal");
    let store = store(&dir);
    let generation = || {
        let txn = store.db.begin_write().unwrap();
        super::super::generation(&txn).unwrap()
    };
    let before = generation();
    store.replace_proxies(&[node()]).unwrap();
    let mut refreshed = subscription();
    refreshed.last_updated_at = Some(9);
    store.replace_proxy_subscriptions(&[refreshed]).unwrap();
    assert_eq!(generation(), before);

    let broken = format!("{}broken", crate::storage::PROXY_SECRET_PREFIX);
    store
        .save_settings_doc_value(
            SETTINGS_PROXY_SUBSCRIPTIONS,
            &json!({"subscriptions":[{"id":"sub", "name":"Sub", "url":broken}]}),
        )
        .unwrap();
    assert!(store.build_fixed_sync_snapshot("device", "test").is_err());
    // An excluded category is not even decrypted.
    let selection = CloudSyncSelection::only(CloudSyncCategory::Notes);
    store
        .project_selected_sync("password", &selection, KeybindingPlatform::Linux, 0)
        .unwrap();
}
