use serde_json::{Value, json};

use crate::models::network::{ProxyConfig, ProxyNodeOptions};
use crate::sync_schema::proxy_node::{SUBSCRIPTION_KIND, keep_known_nodes};
use crate::sync_schema::{
    SyncFieldId, SyncProjection, SyncResourceId, apply_record, is_secret_field, project_record,
    valid_fixed_cloud_sync_value,
};

fn node() -> Value {
    json!({
        "id":"node", "name":"Node", "protocol":"vless", "host":"node.example", "port":443,
        "password":"fixture-uuid", "subscription_id":"sub", "subscription_node_key":"Node",
        "node_options":{"sni":"sni.example", "insecure":false, "future_option":"local"},
        "future_field":"local"
    })
}

fn projection(records: &[Value], understands_nodes: bool) -> SyncProjection {
    let mut projection = SyncProjection::default();
    projection.complete.insert("proxy".into());
    if understands_nodes {
        projection.complete.insert(SUBSCRIPTION_KIND.into());
    }
    for record in records {
        let id = record["id"].as_str().unwrap();
        let fields = project_record("proxy", record).unwrap();
        projection.record("proxy", id, &fields).unwrap();
    }
    projection
}

/// What a release without node sync publishes for the same record.
fn bare(record: &Value) -> Value {
    let mut record = record.clone();
    for field in super::FIELDS {
        record.as_object_mut().unwrap().remove(*field);
    }
    record
}

#[test]
fn every_node_option_is_portable() {
    let text = |value: &str| Some(value.to_string());
    let options = ProxyNodeOptions {
        sni: text("sni"),
        insecure: true,
        alpn: vec!["h2".into()],
        fingerprint: text("chrome"),
        security: text("reality"),
        flow: text("flow"),
        encryption: text("none"),
        transport: text("ws"),
        transport_path: text("/path"),
        transport_host: text("host"),
        service_name: text("service"),
        reality_public_key: text("key"),
        reality_short_id: text("short"),
        obfs_type: text("salamander"),
        obfs_password: Some("obfs".to_string().into()),
        ports: text("1000-2000"),
        pin_sha256: text("pin"),
        up_mbps: Some(10),
        down_mbps: Some(20),
    };
    let record = serde_json::to_value(ProxyConfig {
        id: "node".into(),
        name: "Node".into(),
        protocol: "hysteria2".into(),
        node_options: Some(options.clone()),
        ..ProxyConfig::default()
    })
    .unwrap();
    let projected = project_record("proxy", &record).unwrap();
    assert_eq!(
        projected["node"]["node_options"],
        serde_json::to_value(options).unwrap()
    );
    let field = SyncFieldId::new(SyncResourceId::new("proxy", "node"), "node");
    assert!(valid_fixed_cloud_sync_value(&field, &projected["node"]));
}

#[test]
fn node_parameters_round_trip_and_unknown_fields_stay_local() {
    let original = node();
    let projected = project_record("proxy", &original).unwrap();
    assert_eq!(projected["node"]["password"], "fixture-uuid");
    assert!(!projected.to_string().contains("future_"));

    let fresh = apply_record("proxy", &Value::Null, &projected).unwrap();
    assert_eq!(project_record("proxy", &fresh).unwrap(), projected);
    assert_eq!(fresh["node_options"]["sni"], "sni.example");

    let mut changed = projected.clone();
    changed["node"]["node_options"]["sni"] = json!("next.example");
    let applied = apply_record("proxy", &original, &changed).unwrap();
    assert_eq!(applied["node_options"]["sni"], "next.example");
    assert_eq!(applied["node_options"]["future_option"], "local");
    assert_eq!(applied["future_field"], "local");
}

#[test]
fn an_ordinary_proxy_password_never_enters_the_projection_or_a_node() {
    let mut proxy = node();
    proxy["protocol"] = json!("socks5");
    proxy["password"] = json!("fixture-socks-secret");
    let projected = project_record("proxy", &proxy).unwrap();
    assert!(projected.get("node").is_none());
    assert!(!projected.to_string().contains("fixture-socks-secret"));

    let mut incoming = project_record("proxy", &node()).unwrap();
    incoming["node"].as_object_mut().unwrap().remove("password");
    let applied = apply_record("proxy", &proxy, &incoming).unwrap();
    assert_eq!(applied["protocol"], "vless");
    assert!(applied.get("password").is_none());
}

#[test]
fn an_older_writer_neither_deletes_nor_strips_known_nodes() {
    let known = projection(&[node()], true);
    let mut missing = projection(&[], false);
    keep_known_nodes(&known.values, &mut missing);
    assert_eq!(missing.values, known.values);

    let mut stale = bare(&node());
    stale["name"] = json!("Renamed");
    stale["host"] = json!("other.example");
    let mut incoming = projection(&[stale], false);
    keep_known_nodes(&known.values, &mut incoming);
    let value = |field: &str| {
        let field = SyncFieldId::new(SyncResourceId::new("proxy", "node"), field);
        incoming.values[&field.key()].decode().unwrap()
    };
    assert_eq!(value("name"), "Renamed");
    // The credential and the address it belongs to stay together.
    assert_eq!(value("endpoint")["host"], "node.example");
    assert_eq!(value("node")["password"], "fixture-uuid");
}

#[test]
fn a_writer_that_understands_nodes_can_delete_or_replace_them() {
    let known = projection(&[node()], true);
    let mut deleted = projection(&[], true);
    keep_known_nodes(&known.values, &mut deleted);
    assert!(deleted.values.is_empty());

    let mut socks = bare(&node());
    socks["protocol"] = json!("socks5");
    let mut replaced = projection(&[socks], true);
    let before = replaced.clone();
    keep_known_nodes(&known.values, &mut replaced);
    assert_eq!(replaced.values, before.values);
}

#[test]
fn node_parameters_and_subscription_urls_are_masked_in_reviews() {
    let secret = |kind: &str, field: &str| {
        is_secret_field(&SyncFieldId::new(SyncResourceId::new(kind, "id"), field))
    };
    assert!(secret("proxy", "node"));
    assert!(secret(SUBSCRIPTION_KIND, "url"));
    assert!(secret("password", "value"));
    assert!(!secret("proxy", "endpoint"));
    assert!(!secret(SUBSCRIPTION_KIND, "name"));
}
