use std::path::PathBuf;
use std::time::Duration;

pub(super) const DEFAULT_CDP_TIMEOUT: Duration = Duration::from_secs(20);
pub(super) const DEFAULT_LOAD_TIMEOUT: Duration = Duration::from_secs(15);
pub(super) const SPA_HYDRATION_SETTLE_TIMEOUT: Duration = Duration::from_millis(2500);
pub(super) const NAV_START_PROBE_WINDOW: Duration = Duration::from_millis(20);
pub(super) const NO_OP_RECHECK_DELAY: Duration = Duration::from_millis(150);
pub(super) const NO_OP_IDLE_RECHECK_DELAY: Duration = Duration::from_millis(35);
pub(super) const NO_OP_NETWORK_RECHECK_DELAY: Duration = Duration::from_millis(1_200);
pub(super) const WAIT_TIMEOUT_PREVIEW_TIMEOUT: Duration = Duration::from_millis(1_500);
pub(super) const WAIT_TIMEOUT_PREVIEW_MAX_CHARS: usize = 280;
pub(super) const DEFAULT_MAX_SNAPSHOT_CHARS: usize = 32_000;
pub(super) const ISOLATED_WORLD_NAME: &str = "__sessfork_ls_isolated";
pub(super) const EVAL_ISOLATED_WORLD_NAME: &str = "__sessfork_eval_isolated";
pub const MAX_BATCH_STEPS: usize = 12;
pub(super) const MAX_BATCH_STEP_WAIT_SECS: f64 = 10.0;
pub(super) const MAX_BATCH_TOTAL_WAIT_SECS: f64 = 15.0;
pub(super) const DEFAULT_BATCH_TEXT_WAIT_SECS: f64 = 5.0;
pub(super) const MAX_BATCH_WALL_TIMEOUT: Duration = Duration::from_secs(25);
pub(super) const TRUSTED_CLICK_HOVER_DELAY: Duration = Duration::from_millis(40);
pub const MAX_UPLOAD_FILES: usize = 20;
pub const MAX_SCOUT_URLS: usize = 8;

pub struct BrowserConfig {
    pub moli_bin: Option<PathBuf>,
    pub cdp_url: Option<String>,
    pub initial_storage_state: Option<PathBuf>,
    pub output_dir: PathBuf,
    pub profiles_dir: PathBuf,
    pub default_profile: Option<String>,
    pub block_private_networks: bool,
    pub upload_roots: Vec<PathBuf>,
    pub max_upload_bytes: u64,
    pub enable_layout: bool,
    pub default_compact: bool,
    pub default_diff: bool,
    pub guard_destructive: bool,
    pub idle_timeout: Option<Duration>,
    pub headed_browser: Option<PathBuf>,
    pub handoff_enabled: bool,
    pub handoff_timeout: Duration,
    pub trace_ring_steps: usize,
}
