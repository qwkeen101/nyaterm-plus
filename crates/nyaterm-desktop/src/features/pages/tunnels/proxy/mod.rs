mod editor;
mod helpers;
mod rows;
mod sections;
mod subscription;

pub(super) use editor::network_proxy_editor_content;
pub(super) use sections::{proxy_section, proxy_sections};
pub(super) use subscription::{
    network_proxy_subscription_dialog_content, proxy_subscriptions_section,
};
