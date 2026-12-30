//! User agents and bots.
pub(crate) mod bots;
mod catalog;
mod charts;
pub(crate) mod common;
mod data;
mod detail;
mod detect;
mod flows;
pub(crate) mod groups;
pub(crate) mod labels;
mod policy;
mod rules;
mod screen;

pub(crate) use bots::Screen as Bots;
pub use labels::{cat_label, fam_label, sub_label, sus_label, AI_CAT, BROWSER_CAT, FAKE_CAT};
pub use policy::Policy;
pub(crate) use screen::Screen as Agents;

/// ua/common.js policyDialog: simulation, confirmation, rule. True once the rule was saved.
pub async fn policy_dialog(o: Policy) -> bool {
    policy::dialog(o).await
}
