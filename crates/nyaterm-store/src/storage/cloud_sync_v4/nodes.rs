//! Proxy nodes and subscriptions between the sync projection and the database.
//!
//! The projection compares and transports their plaintext inside the sealed
//! replica. The database only ever receives ciphertext under the local vault key.
use std::collections::BTreeMap;

use nyaterm_core::sync_schema::proxy_node::{SUBSCRIPTION_KIND, SUBSCRIPTIONS_ENTITY, is_node};
use nyaterm_core::sync_schema::{apply_record, project_record};
use redb::ReadableTable;
use serde_json::{Value, json};

use super::{invalid, secrets};
use crate::storage::{
    ConnectionStore, PROXIES_TABLE, PROXY_PREFIX, SETTINGS_PROXY_SUBSCRIPTIONS, SETTINGS_TABLE,
    StorageError, open_proxy_secret, seal_proxy_secret, write_json_in_txn,
};

const PROXIES_ENTITY: &str = "proxies";

/// The stored form of one collection, before and after an apply.
pub(super) struct StoredChange {
    pub(super) before: Value,
    pub(super) after: Value,
}

pub(super) struct StoredNodes {
    pub(super) proxies: StoredChange,
    pub(super) subscriptions: StoredChange,
}

/// Ordinary proxy passwords are local credentials and stay as stored.
fn secret_pointers(entity: &str, record: &Value) -> &'static [&'static str] {
    if entity == SUBSCRIPTIONS_ENTITY {
        &["/url"]
    } else if is_node(record) {
        &["/password", "/node_options/obfs_password"]
    } else {
        &[]
    }
}

/// Decrypt in place. A secret that cannot be read fails the whole projection:
/// leaving it out would look like the user had cleared it.
pub(super) fn open(
    store: &ConnectionStore,
    entities: &mut BTreeMap<String, String>,
) -> Result<(), StorageError> {
    let crypto = store.credential_crypto()?;
    let token = store.load_master_key_token()?;
    for entity in [PROXIES_ENTITY, SUBSCRIPTIONS_ENTITY] {
        let raw = entities.get(entity).ok_or_else(invalid)?;
        let mut records: Vec<Value> = serde_json::from_str(raw)?;
        for record in &mut records {
            for pointer in secret_pointers(entity, record) {
                let Some(Value::String(secret)) = record.pointer_mut(pointer) else {
                    continue;
                };
                if let Some(plaintext) = open_proxy_secret(&crypto, token.as_deref(), secret)? {
                    *secret = plaintext;
                }
            }
        }
        entities.insert(entity.into(), serde_json::to_string(&records)?);
    }
    Ok(())
}

/// Prepare what the database will receive. Call before the write transaction:
/// this may have to create the vault key, which opens a transaction of its own.
///
/// `snapshot` is the projection the apply started from, so a secret that equals
/// it keeps its stored bytes and is not journaled as another edit.
pub(super) fn seal(
    store: &ConnectionStore,
    snapshot: &BTreeMap<String, String>,
    entities: &BTreeMap<String, Value>,
) -> Result<StoredNodes, StorageError> {
    let crypto = store.credential_crypto()?;
    // The credential scope installs this key together with the records.
    let mut token = secrets::master_key_token(entities)?;
    let mut change = |entity: &str, stored: Vec<Value>| -> Result<StoredChange, StorageError> {
        let opened: Vec<Value> = serde_json::from_str(snapshot.get(entity).ok_or_else(invalid)?)?;
        let empty = json!([]);
        let mut after = entities.get(entity).unwrap_or(&empty).clone();
        for record in after.as_array_mut().ok_or_else(invalid)? {
            let previous = |records: &[Value], pointer: &str| {
                records
                    .iter()
                    .find(|other| other.get("id") == record.get("id"))
                    .filter(|other| entity == SUBSCRIPTIONS_ENTITY || is_node(other))
                    .and_then(|other| other.pointer(pointer))
                    .cloned()
            };
            let mut sealed = Vec::new();
            for pointer in secret_pointers(entity, record) {
                let Some(value) = record.pointer(pointer) else {
                    continue;
                };
                let Some(plaintext) = value.as_str().filter(|value| !value.is_empty()) else {
                    continue;
                };
                if previous(&opened, pointer).as_ref() == Some(value)
                    && let Some(unchanged) = previous(&stored, pointer)
                {
                    sealed.push((*pointer, unchanged));
                    continue;
                }
                if token.is_none() {
                    token = Some(store.get_or_create_master_key_token(&crypto)?);
                }
                let secret = seal_proxy_secret(&crypto, token.as_deref(), None, plaintext)?;
                sealed.push((*pointer, Value::String(secret)));
            }
            for (pointer, secret) in sealed {
                *record.pointer_mut(pointer).ok_or_else(invalid)? = secret;
            }
        }
        Ok(StoredChange {
            before: Value::Array(stored),
            after,
        })
    };
    Ok(StoredNodes {
        proxies: change(
            PROXIES_ENTITY,
            store.list_raw_json_values_by_prefix(PROXIES_TABLE, PROXY_PREFIX)?,
        )?,
        subscriptions: change(SUBSCRIPTIONS_ENTITY, store.stored_proxy_subscriptions()?)?,
    })
}

/// Rebase on the locked document. When a subscription was last refreshed is
/// this device's own observation, and unknown wrapper fields are not ours.
pub(super) fn write_subscriptions(
    txn: &redb::WriteTransaction,
    change: &StoredChange,
) -> Result<(), StorageError> {
    if change.before == change.after {
        return Ok(());
    }
    let mut document: Value = txn
        .open_table(SETTINGS_TABLE)?
        .get(SETTINGS_PROXY_SUBSCRIPTIONS)?
        .map(|raw| serde_json::from_slice(raw.value()))
        .transpose()?
        .unwrap_or_else(|| json!({}));
    let current = document
        .get("subscriptions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut next = Vec::new();
    for record in change.after.as_array().ok_or_else(invalid)? {
        let stored = current
            .iter()
            .find(|stored| stored.get("id") == record.get("id"));
        next.push(match stored {
            Some(stored) => {
                let projected = project_record(SUBSCRIPTION_KIND, record).map_err(|_| invalid())?;
                apply_record(SUBSCRIPTION_KIND, stored, &projected).map_err(|_| invalid())?
            }
            None => record.clone(),
        });
    }
    document
        .as_object_mut()
        .ok_or_else(invalid)?
        .insert("subscriptions".into(), Value::Array(next));
    write_json_in_txn(txn, SETTINGS_TABLE, SETTINGS_PROXY_SUBSCRIPTIONS, &document)
}

#[cfg(test)]
mod tests;
