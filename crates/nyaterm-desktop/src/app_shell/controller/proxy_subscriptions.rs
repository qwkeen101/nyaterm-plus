//! Background refresh of proxy subscriptions.
//!
//! Every workspace window holds its own copy of the tunnel catalog, so the
//! schedule lives here, once per process: each due update runs in exactly one
//! window, and the others pick up the result through the shared Tunnels
//! refresh.

use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gpui::Context;

use super::DesktopController;

/// How often due subscriptions are looked for. Intervals are whole hours, so
/// a minute of slack is invisible to the user.
const CHECK_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(super) struct SubscriptionAutoUpdateSchedule {
    /// Unix seconds of the latest automatic attempt per subscription id. It
    /// spaces out retries after a failure and covers the moment between a
    /// finished update and the other windows seeing its result.
    attempts: HashMap<String, i64>,
}

impl DesktopController {
    pub(super) fn start_subscription_auto_update_runtime(&mut self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(CHECK_INTERVAL).await;
                if this
                    .update(cx, |controller, cx| controller.tick_subscription_auto_update(cx))
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();
    }

    fn tick_subscription_auto_update(&mut self, cx: &mut Context<Self>) {
        if self.process_quitting {
            return;
        }
        // Any open window can run the update; prefer the one used last.
        let Some(app) = self
            .most_recent_workspace_id
            .into_iter()
            .chain(self.windows.keys().copied())
            .filter(|id| !self.closing_workspaces.contains(id))
            .find_map(|id| {
                self.windows
                    .get(&id)?
                    .shell
                    .upgrade()
                    .and_then(|shell| shell.read(cx).app.clone())
            })
        else {
            return;
        };
        let now = unix_now();
        let due = app
            .read(cx)
            .due_proxy_subscription_auto_updates(&self.subscription_auto_update.attempts, now);
        if due.is_empty() {
            return;
        }
        for subscription_id in &due {
            self.subscription_auto_update
                .attempts
                .insert(subscription_id.clone(), now);
        }
        app.update(cx, |app, cx| {
            for subscription_id in due {
                app.start_proxy_subscription_auto_update(subscription_id, cx);
            }
        });
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}
