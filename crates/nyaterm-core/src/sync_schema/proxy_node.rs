//! Proxy nodes and node subscriptions in the portable projection.
//!
//! A sing-box node is unusable without its credential and transport options, so
//! they travel as one atomic group beside the address. An ordinary SOCKS or HTTP
//! password stays local credential material and never enters that group.
use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::{
    SyncFieldId, SyncProjection, SyncResourceId, SyncValue, SyncValues, fixed_scalar_or_list,
    overlay_classified, pick,
};
use crate::models::network::is_singbox_protocol;

pub const SUBSCRIPTION_KIND: &str = "proxy_subscription";
/// Snapshot entity with the subscriptions. Releases without node sync never
/// write it, so its presence also proves that the writer understands nodes.
pub const SUBSCRIPTIONS_ENTITY: &str = "proxy_subscriptions";
pub(super) const SUBSCRIPTION_FIELDS: &[&str] = &["name", "group_id", "url", "auto_update_hours"];
pub(super) const NODE: &str = "node";

const OPTIONS: &str = "node_options";
const FIELDS: &[&str] = &[
    "password",
    OPTIONS,
    "subscription_id",
    "subscription_node_key",
    "subscription_custom_name",
];
const OPTION_FIELDS: &[&str] = &[
    "sni",
    "insecure",
    "alpn",
    "fingerprint",
    "security",
    "flow",
    "encryption",
    "transport",
    "transport_path",
    "transport_host",
    "service_name",
    "reality_public_key",
    "reality_short_id",
    "obfs_type",
    "obfs_password",
    "ports",
    "pin_sha256",
    "up_mbps",
    "down_mbps",
];

/// Accepts a stored proxy record as well as a projected endpoint group.
pub fn is_node(record: &Value) -> bool {
    record
        .get("protocol")
        .and_then(Value::as_str)
        .is_some_and(is_singbox_protocol)
}

/// Node parameters and subscription URLs carry credentials.
pub(super) fn is_secret_field(field: &SyncFieldId) -> bool {
    matches!(
        (field.resource.kind.as_str(), field.field.as_str()),
        ("proxy", NODE) | (SUBSCRIPTION_KIND, "url")
    )
}

/// Data that releases without node sync cannot write.
pub(crate) fn is_unknown_to_older_releases(field: &SyncFieldId) -> bool {
    field.resource.kind == SUBSCRIPTION_KIND
        || (field.resource.kind == "proxy" && field.field == NODE)
}

fn is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.is_empty(),
        Value::Array(items) => items.is_empty(),
        Value::Object(fields) => fields.is_empty(),
        _ => false,
    }
}

fn without_empty(value: Value) -> Value {
    match value {
        Value::Object(fields) => Value::Object(
            fields
                .into_iter()
                .filter(|(_, value)| !is_empty(value))
                .collect(),
        ),
        value => value,
    }
}

/// `None` for ordinary proxies and for a node that arrived without parameters:
/// neither may look like a device that cleared them.
pub(super) fn project(record: &Value) -> Option<Value> {
    if !is_node(record) {
        return None;
    }
    let mut node = pick(record, FIELDS);
    if let Some(options) = node.get_mut(OPTIONS) {
        *options = without_empty(pick(options, OPTION_FIELDS));
    }
    Some(without_empty(node)).filter(|node| !is_empty(node))
}

pub(super) fn is_valid(node: &Value) -> bool {
    node.as_object().is_some_and(|fields| {
        fields.iter().all(|(field, value)| {
            if field == OPTIONS {
                value
                    .as_object()
                    .is_some_and(|options| options.values().all(fixed_scalar_or_list))
                    && pick(value, OPTION_FIELDS) == *value
            } else {
                fixed_scalar_or_list(value)
            }
        })
    }) && pick(node, FIELDS) == *node
}

/// Replace the portable parameters of `record`, whose address is already
/// applied. Fields and options this release does not know stay untouched.
pub(super) fn apply(
    original: &Value,
    record: &mut Value,
    node: Option<&Value>,
) -> Result<(), String> {
    if node.is_some_and(|node| !node.is_object()) {
        return Err("Invalid proxy node group".into());
    }
    let before = project(original).unwrap_or_else(|| json!({}));
    let next = node
        .filter(|_| is_node(record))
        .map(|node| pick(node, FIELDS))
        .unwrap_or_else(|| json!({}));
    let becomes_node = is_node(record) && !is_node(original);
    let fields = record.as_object_mut().ok_or("Invalid proxy record")?;
    if becomes_node {
        // A local SOCKS or HTTP password must never turn into a node credential.
        fields.remove("password");
    }
    for field in FIELDS {
        let (old, new) = (before.get(*field), next.get(*field));
        if *field == OPTIONS && (old.is_some() || new.is_some()) {
            let options = overlay_classified(
                fields.get(OPTIONS).unwrap_or(&Value::Null),
                old.unwrap_or(&Value::Null),
                &pick(new.unwrap_or(&Value::Null), OPTION_FIELDS),
            );
            if is_empty(&options) {
                fields.remove(OPTIONS);
            } else {
                fields.insert(OPTIONS.into(), options);
            }
        } else if let Some(new) = new {
            fields.insert((*field).into(), new.clone());
        } else if old.is_some() {
            fields.remove(*field);
        }
    }
    Ok(())
}

/// Keep what this device knows about nodes that `incoming` merely names.
///
/// Releases without node sync copy a node's name and address and drop the rest,
/// so their silence is no deletion: a missing node stays whole, and a bare one
/// keeps its address and parameters together. Only a writer that understands
/// nodes can delete one or turn it into another protocol.
pub fn keep_known_nodes(known: &SyncValues, incoming: &mut SyncProjection) {
    if !incoming.complete.contains("proxy") {
        return;
    }
    let understands_nodes = incoming.complete.contains(SUBSCRIPTION_KIND);
    let mut proxies = BTreeMap::<String, BTreeMap<String, (&String, &SyncValue)>>::new();
    for (key, value) in known {
        if let Some(field) = SyncFieldId::from_key(key)
            && field.resource.kind == "proxy"
        {
            proxies
                .entry(field.resource.id)
                .or_default()
                .insert(field.field, (key, value));
        }
    }
    for (id, fields) in proxies {
        let Some(node) = fields.get(NODE) else {
            continue;
        };
        if incoming.values.contains_key(node.0) {
            continue;
        }
        let resource = SyncResourceId::new("proxy", id);
        let kept = if !incoming
            .values
            .contains_key(&SyncFieldId::presence(resource.clone()).key())
        {
            if understands_nodes {
                continue;
            }
            fields.into_values().collect::<Vec<_>>()
        } else {
            let still_a_node = incoming
                .values
                .get(&SyncFieldId::new(resource, "endpoint").key())
                .and_then(|endpoint| endpoint.decode().ok())
                .is_some_and(|endpoint| is_node(&endpoint));
            if understands_nodes && !still_a_node {
                continue;
            }
            ["endpoint", NODE]
                .into_iter()
                .filter_map(|field| fields.get(field).copied())
                .collect()
        };
        incoming.values.extend(
            kept.into_iter()
                .map(|(key, value)| (key.clone(), value.clone())),
        );
    }
}

#[cfg(test)]
mod tests;
