//! Modular `sessfork-mcp` browser orchestrator (`BrowserManager` + capability submodules).
//!
//! `BrowserManager` composes four disjoint sibling fields (`core`, `guard`, `trace`, `handoff`)
//! so cross-cutting `ActionHook`s borrow `&mut self` alongside `&mut BrowserCore` with zero
//! `RefCell`, zero `Mutex`, and compile-time static dispatch.

mod actions;
mod batch;
mod config;
mod eval_ops;
mod extract;
mod forms_ops;
mod frames;
mod handoff_ops;
mod hooks;
mod lifecycle;
mod navigate;
mod network_ops;
mod params;
mod receipt;
mod snapshot;
mod state;
mod storage_sync;
mod trace_ops;
mod wait;
mod webmcp_ops;

#[cfg(test)]
mod tests;

pub use config::BrowserConfig;
pub use params::{
    parse_batch_params, parse_batch_steps, parse_save_playbook_spec, parse_scout_options,
    parse_upload_paths, ActionSnapshotOptions, NavigateCallOptions, NavigateExtractMode,
    NavigationWaitUntil,
};

use handoff_ops::HandoffController;
use hooks::{GuardHook, TraceHook};
use state::BrowserCore;

pub struct BrowserManager {
    core: BrowserCore,
    guard: GuardHook,
    trace: TraceHook,
    handoff: HandoffController,
}
