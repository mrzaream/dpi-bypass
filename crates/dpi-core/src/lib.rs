//! Core, platform-independent logic for the DPI bypass tool:
//! packet parsing, TLS/HTTP/DNS inspection, composable desync strategies,
//! the flow engine, domain rules, auto-tune ranking, diagnostics
//! classification and the GUI/service IPC protocol.

pub mod autotune;
pub mod config;
pub mod diagnostics;
pub mod dns;
pub mod engine;
pub mod http;
pub mod ipc;
pub mod packet;
pub mod rules;
pub mod strategy;
pub mod tls;

pub use config::Config;
pub use engine::{Engine, EngineEvent, EngineEventKind, EngineStats, Instruction, TrialOverride};
pub use strategy::Strategy;
