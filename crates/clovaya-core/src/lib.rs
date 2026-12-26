//! Clovaya core: rule parsing, analysis, cleaning, registry review, and local tools.
//!
//! The core is deliberately UI-free. Every operation that touches the filesystem,
//! registry, Windows Update, or process state lives here so the Tauri shell and the
//! CLI share exactly the same safety checks.

pub mod browser;
pub mod drivers;
pub mod engine;
pub mod handlers;
pub mod health;
pub mod model;
pub mod monitor;
pub mod paths;
pub mod registry;
pub mod rules;
pub mod scheduler;
pub mod security;
pub mod settings;
pub mod tools;
pub mod updaters;
pub mod util;
pub mod wipe;

pub use model::*;
pub use rules::RulePack;

/// The product name used in logs and UI copy.
pub const PRODUCT_NAME: &str = "Clovaya";
