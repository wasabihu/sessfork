mod api_server;
mod ax;
mod browser;
mod cdp;
mod downloads;
mod forms;
mod guard;
mod handoff;
mod launcher;
mod markdown;
mod mcp;
mod native_host;
mod network;
mod packs;
mod primitives;
mod profile;
mod proxy;
mod storage;
mod table;
mod trace;
mod webmcp;
mod ws_cdp;

use browser::{BrowserConfig, BrowserManager};
use packs::{McpSession, PackSet, PackState, ParsedPacks, SchemaStyle, ToolsetMode};
#[cfg(test)]
use primitives::local_app_data_moli_candidates;
use primitives::{
    default_home_dir, find_moli_binary, parse_idle_timeout_secs, DEFAULT_IDLE_TIMEOUT_SECS,
};
use serde_json::Value;
use std::env;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
static MCP_STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_mcp_shutdown_signal(_sig: libc::c_int) {
    MCP_STOP_REQUESTED.store(true, Ordering::Release);
}

#[cfg(unix)]
fn install_mcp_shutdown_signal_handlers() {
    MCP_STOP_REQUESTED.store(false, Ordering::Release);
    // SAFETY: `handle_mcp_shutdown_signal` only stores to an `AtomicBool`, which is async-signal-safe.
    unsafe {
        let _ = libc::signal(
            libc::SIGINT,
            handle_mcp_shutdown_signal as *const () as libc::sighandler_t,
        );
        let _ = libc::signal(
            libc::SIGTERM,
            handle_mcp_shutdown_signal as *const () as libc::sighandler_t,
        );
    }
}

#[cfg(unix)]
fn mcp_shutdown_requested() -> bool {
    MCP_STOP_REQUESTED.load(Ordering::Acquire)
}

#[cfg(not(unix))]
fn install_mcp_shutdown_signal_handlers() {}

#[cfg(not(unix))]
fn mcp_shutdown_requested() -> bool {
    false
}

fn print_help() {
    println!(
        "sessfork-mcp {} — Native Rust CDP MCP server & Native Messaging host for sessfork + lexmount/moli\n\n\
         USAGE:\n\
           sessfork-mcp [OPTIONS]                      Run stdio MCP server (default)\n\
           sessfork-mcp serve-api [OPTIONS]            Run local loopback CDP lifecycle REST API\n\
           sessfork-mcp native-host [OPTIONS]          Run Chrome/Edge Native Messaging session bridge\n\
           sessfork-mcp register-host --extension-id <ID> [--browser chrome|edge|brave|chromium|all]\n\
           sessfork-mcp setup --mcp-file <PATH> [--format auto|standard|opencode]\n\n\
         MCP OPTIONS:\n\
           --moli <PATH>           Path to moli binary (auto-detected by default)\n\
           --cdp-url <URL>         Attach to any loopback CDP server (Chromium/CEF/Owl/Moli,\n\
                                   e.g. http://127.0.0.1:9222 or ws://127.0.0.1:9222/devtools/...)\n\
           --storage-state <PATH>  Initial Playwright storageState JSON file\n\
           --output-dir <PATH>     Allowed root directory for storageState hot-reload & screenshots\n\
           --profile <NAME>        Pre-registered local sessfork profile name for the default context\n\
           --profiles-dir <PATH>   Root directory for named profiles (default: ~/.sessfork/profiles)\n\
           --block-private-networks  Forward --block-private-networks & --block-host-file-access to managed Moli\n\
           --upload-root <PATH>    Allowed root directory for browser_file_upload (repeatable; disabled by default)\n\
           --max-upload-mb <MB>    Max single-file size in MiB for browser_file_upload (default: 100, range: 1..10240)\n\
           --idle-timeout-secs <N> Auto-close managed Moli after N idle seconds (default: 300, 0 disables; env: SESSFORK_MOLI_IDLE_TIMEOUT_SECS)\n\
           --headed-browser <PATH> Path to desktop Chrome/Chromium/Edge/Brave binary for browser_handoff\n\
           --no-handoff            Disable browser_handoff human-takeover tool explicitly\n\
           --handoff-timeout-secs <N> Handoff window TTL in seconds (default: 600, range: 60..=3600)\n\
           --layout                Enable Moli layout engine (required for screenshots)\n\
           --compact               Default to zero-layout distilled snapshots & modal scoping\n\
           --diff                  Default to Action Receipt + delta diff on click/type/press_key\n\
           --guard-destructive     Block destructive clicks/submits/mutations & isolate browser_evaluate (env: SESSFORK_GUARD_DESTRUCTIVE)\n\
           --no-guard-destructive  Explicitly disable --guard-destructive (overrides env)\n\
           --trace-steps <N>       In-memory flight recorder ring size per context (default: 128, range: 1..=1024; env: SESSFORK_TRACE_STEPS)\n\
           --toolset <full|core>   MCP tools/list schema mode: 'full' (27 tools, default) or 'core' (9 orthogonal tools, ~5x fewer tokens; env: SESSFORK_MCP_TOOLSET)\n\
           --packs <CSV|PRESET>    Capability packs (core,extract,forms,batch,network,eval,handoff,trace,webmcp,guard) or preset (minimal|research|triage|automation|all; env: SESSFORK_MCP_PACKS)\n\
           --deny-packs <CSV>      Fail-closed blocked packs removed from tools/list and rejected on dispatch (cannot deny core; env: SESSFORK_MCP_DENY_PACKS)\n\
           --dynamic-packs         Enable on-demand browser_load_pack meta-tool + notifications/tools/list_changed (env: SESSFORK_MCP_DYNAMIC_PACKS)\n\
           --schema-style <MODE>   Tool schema verbosity: 'auto' (default), 'compact', or 'full' (env: SESSFORK_MCP_SCHEMA_STYLE)\n\
           -V, --version           Print version\n\
           -h, --help              Print help",
        env!("CARGO_PKG_VERSION")
    );
}

#[derive(Default)]
struct CliEnv<'a> {
    idle: Option<&'a str>,
    guard: Option<&'a str>,
    trace_steps: Option<&'a str>,
    toolset: Option<&'a str>,
    packs: Option<&'a str>,
    deny_packs: Option<&'a str>,
    dynamic_packs: Option<&'a str>,
    schema_style: Option<&'a str>,
}

struct ParsedCli {
    cfg: BrowserConfig,
    preloaded_profile: Option<profile::LoadedProfile>,
    session: McpSession,
}

fn parse_cli_args(args: &[String]) -> Result<ParsedCli, i32> {
    let env_idle = env::var("SESSFORK_MOLI_IDLE_TIMEOUT_SECS").ok();
    let env_guard = env::var("SESSFORK_GUARD_DESTRUCTIVE").ok();
    let env_trace_steps = env::var("SESSFORK_TRACE_STEPS").ok();
    let env_toolset = env::var("SESSFORK_MCP_TOOLSET").ok();
    let env_packs = env::var("SESSFORK_MCP_PACKS").ok();
    let env_deny_packs = env::var("SESSFORK_MCP_DENY_PACKS").ok();
    let env_dynamic_packs = env::var("SESSFORK_MCP_DYNAMIC_PACKS").ok();
    let env_schema_style = env::var("SESSFORK_MCP_SCHEMA_STYLE").ok();
    parse_cli_args_with_env(
        args,
        &CliEnv {
            idle: env_idle.as_deref(),
            guard: env_guard.as_deref(),
            trace_steps: env_trace_steps.as_deref(),
            toolset: env_toolset.as_deref(),
            packs: env_packs.as_deref(),
            deny_packs: env_deny_packs.as_deref(),
            dynamic_packs: env_dynamic_packs.as_deref(),
            schema_style: env_schema_style.as_deref(),
        },
    )
}

#[cfg(test)]
fn parse_args_with_profile(
    args: &[String],
) -> Result<(BrowserConfig, Option<profile::LoadedProfile>), i32> {
    parse_cli_args(args).map(|p| (p.cfg, p.preloaded_profile))
}

#[cfg(test)]
fn parse_args(args: &[String]) -> Result<BrowserConfig, i32> {
    parse_args_with_profile(args).map(|(cfg, _)| cfg)
}

#[cfg(test)]
fn parse_args_with_env(
    args: &[String],
    env_idle: Option<&str>,
    env_guard: Option<&str>,
) -> Result<BrowserConfig, i32> {
    parse_args_with_all_env_ext(args, env_idle, env_guard, None, None).map(|(cfg, _)| cfg)
}

#[cfg(test)]
fn parse_args_with_all_env(
    args: &[String],
    env_idle: Option<&str>,
    env_guard: Option<&str>,
    env_trace_steps: Option<&str>,
) -> Result<BrowserConfig, i32> {
    parse_args_with_all_env_ext(args, env_idle, env_guard, env_trace_steps, None)
        .map(|(cfg, _)| cfg)
}

#[cfg(test)]
fn parse_args_with_all_env_ext(
    args: &[String],
    env_idle: Option<&str>,
    env_guard: Option<&str>,
    env_trace_steps: Option<&str>,
    env_toolset: Option<&str>,
) -> Result<(BrowserConfig, Option<profile::LoadedProfile>), i32> {
    parse_cli_args_with_env(
        args,
        &CliEnv {
            idle: env_idle,
            guard: env_guard,
            trace_steps: env_trace_steps,
            toolset: env_toolset,
            ..CliEnv::default()
        },
    )
    .map(|p| (p.cfg, p.preloaded_profile))
}

fn parse_cli_args_with_env(args: &[String], env_cfg: &CliEnv<'_>) -> Result<ParsedCli, i32> {
    let mut moli_arg: Option<String> = None;
    let mut cdp_url_arg: Option<String> = None;
    let mut state_arg: Option<PathBuf> = None;
    let mut output_dir: Option<PathBuf> = None;
    let mut profiles_dir_arg: Option<PathBuf> = None;
    let mut default_profile_arg: Option<String> = None;
    let mut block_private_networks = false;
    let mut upload_roots: Vec<PathBuf> = Vec::new();
    let mut max_upload_bytes: u64 = storage::DEFAULT_MAX_UPLOAD_BYTES;
    let mut idle_timeout: Option<Duration> =
        Some(Duration::from_secs(DEFAULT_IDLE_TIMEOUT_SECS));
    let mut idle_timeout_cli_set = false;
    let mut enable_layout = false;
    let mut default_compact = false;
    let mut default_diff = false;
    let mut guard_destructive = false;
    let mut guard_destructive_cli_set = false;
    let mut headed_browser: Option<PathBuf> = None;
    let mut handoff_enabled = true;
    let mut handoff_timeout = Duration::from_secs(handoff::DEFAULT_HANDOFF_TIMEOUT_SECS);
    let mut trace_ring_steps: usize = trace::DEFAULT_TRACE_RING_STEPS;
    let mut trace_steps_cli_set = false;
    let mut toolset = ToolsetMode::Full;
    let mut toolset_cli_set = false;
    let mut packs_cli: Option<ParsedPacks> = None;
    let mut deny_packs_cli: Option<PackSet> = None;
    let mut dynamic_packs_cli: Option<bool> = None;
    let mut schema_style_cli: Option<SchemaStyle> = None;

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-h" || a == "--help" {
            print_help();
            return Err(0);
        } else if a == "-V" || a == "--version" {
            println!("sessfork-mcp {}", env!("CARGO_PKG_VERSION"));
            return Err(0);
        } else if a == "--layout" {
            enable_layout = true;
        } else if a == "--compact" {
            default_compact = true;
        } else if a == "--diff" {
            default_diff = true;
        } else if a == "--guard-destructive" {
            guard_destructive = true;
            guard_destructive_cli_set = true;
        } else if a == "--no-guard-destructive" {
            guard_destructive = false;
            guard_destructive_cli_set = true;
        } else if let Some(val) = a.strip_prefix("--guard-destructive=") {
            guard_destructive = match guard::parse_guard_destructive_env(val) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("sessfork-mcp error: {}", e);
                    return Err(2);
                }
            };
            guard_destructive_cli_set = true;
        } else if a == "--block-private-networks" {
            block_private_networks = true;
        } else if a == "--no-handoff" {
            handoff_enabled = false;
        } else if let Some(val) = a.strip_prefix("--headed-browser=") {
            let trimmed = val.trim();
            let pb = PathBuf::from(trimmed);
            if trimmed.is_empty() || !pb.is_file() {
                eprintln!(
                    "sessfork-mcp: --headed-browser must point to an existing binary file ('{}')",
                    val
                );
                return Err(2);
            }
            headed_browser = Some(pb);
        } else if a == "--headed-browser" {
            if i + 1 >= args.len() {
                eprintln!("sessfork-mcp: --headed-browser requires a path");
                return Err(2);
            }
            i += 1;
            let trimmed = args[i].trim();
            let pb = PathBuf::from(trimmed);
            if trimmed.is_empty() || !pb.is_file() {
                eprintln!(
                    "sessfork-mcp: --headed-browser must point to an existing binary file ('{}')",
                    args[i]
                );
                return Err(2);
            }
            headed_browser = Some(pb);
        } else if let Some(val) = a.strip_prefix("--handoff-timeout-secs=") {
            handoff_timeout = match handoff::parse_handoff_timeout_secs(val) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("sessfork-mcp: {}", e);
                    return Err(2);
                }
            };
        } else if a == "--handoff-timeout-secs" {
            if i + 1 >= args.len() {
                eprintln!("sessfork-mcp: --handoff-timeout-secs requires a value");
                return Err(2);
            }
            i += 1;
            handoff_timeout = match handoff::parse_handoff_timeout_secs(&args[i]) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("sessfork-mcp: {}", e);
                    return Err(2);
                }
            };
        } else if let Some(val) = a.strip_prefix("--profile=") {
            match profile::validate_profile_name(val) {
                Ok(name) => default_profile_arg = Some(name),
                Err(e) => {
                    eprintln!("sessfork-mcp: {}", e);
                    return Err(2);
                }
            }
        } else if a == "--profile" {
            if i + 1 >= args.len() {
                eprintln!("sessfork-mcp: --profile requires a profile name");
                return Err(2);
            }
            i += 1;
            match profile::validate_profile_name(&args[i]) {
                Ok(name) => default_profile_arg = Some(name),
                Err(e) => {
                    eprintln!("sessfork-mcp: {}", e);
                    return Err(2);
                }
            }
        } else if let Some(val) = a.strip_prefix("--profiles-dir=") {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                eprintln!("sessfork-mcp: --profiles-dir requires a non-empty path");
                return Err(2);
            }
            profiles_dir_arg = Some(PathBuf::from(trimmed));
        } else if a == "--profiles-dir" {
            if i + 1 >= args.len() {
                eprintln!("sessfork-mcp: --profiles-dir requires a path");
                return Err(2);
            }
            i += 1;
            let trimmed = args[i].trim();
            if trimmed.is_empty() {
                eprintln!("sessfork-mcp: --profiles-dir requires a non-empty path");
                return Err(2);
            }
            profiles_dir_arg = Some(PathBuf::from(trimmed));
        } else if let Some(val) = a.strip_prefix("--moli=") {
            moli_arg = Some(val.to_string());
        } else if a == "--moli" && i + 1 < args.len() {
            i += 1;
            moli_arg = Some(args[i].clone());
        } else if let Some(val) = a.strip_prefix("--cdp-url=") {
            cdp_url_arg = Some(val.to_string());
        } else if a == "--cdp-url" && i + 1 < args.len() {
            i += 1;
            cdp_url_arg = Some(args[i].clone());
        } else if let Some(val) = a.strip_prefix("--storage-state=") {
            state_arg = Some(PathBuf::from(val));
        } else if a == "--storage-state" && i + 1 < args.len() {
            i += 1;
            state_arg = Some(PathBuf::from(&args[i]));
        } else if let Some(val) = a.strip_prefix("--output-dir=") {
            output_dir = Some(PathBuf::from(val));
        } else if a == "--output-dir" && i + 1 < args.len() {
            i += 1;
            output_dir = Some(PathBuf::from(&args[i]));
        } else if let Some(val) = a.strip_prefix("--upload-root=") {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                eprintln!("sessfork-mcp: --upload-root requires a non-empty path");
                return Err(2);
            }
            upload_roots.push(PathBuf::from(trimmed));
        } else if a == "--upload-root" && i + 1 < args.len() {
            i += 1;
            let trimmed = args[i].trim();
            if trimmed.is_empty() {
                eprintln!("sessfork-mcp: --upload-root requires a non-empty path");
                return Err(2);
            }
            upload_roots.push(PathBuf::from(trimmed));
        } else if let Some(val) = a.strip_prefix("--max-upload-mb=") {
            match storage::parse_max_upload_mb(val) {
                Ok((_, bytes)) => max_upload_bytes = bytes,
                Err(e) => {
                    eprintln!("sessfork-mcp: {}", e);
                    return Err(2);
                }
            }
        } else if a == "--max-upload-mb" && i + 1 < args.len() {
            i += 1;
            match storage::parse_max_upload_mb(&args[i]) {
                Ok((_, bytes)) => max_upload_bytes = bytes,
                Err(e) => {
                    eprintln!("sessfork-mcp: {}", e);
                    return Err(2);
                }
            }
        } else if let Some(val) = a.strip_prefix("--idle-timeout-secs=") {
            idle_timeout = match parse_idle_timeout_secs(val) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("sessfork-mcp: {}", e);
                    return Err(2);
                }
            };
            idle_timeout_cli_set = true;
        } else if a == "--idle-timeout-secs" {
            if i + 1 >= args.len() {
                eprintln!("sessfork-mcp: --idle-timeout-secs requires a value");
                return Err(2);
            }
            i += 1;
            idle_timeout = match parse_idle_timeout_secs(&args[i]) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("sessfork-mcp: {}", e);
                    return Err(2);
                }
            };
            idle_timeout_cli_set = true;
        } else if let Some(val) = a.strip_prefix("--trace-steps=") {
            trace_ring_steps = match trace::parse_trace_ring_steps(val) {
                Ok(n) => n,
                Err(e) => {
                    eprintln!("sessfork-mcp error: {}", e);
                    return Err(2);
                }
            };
            trace_steps_cli_set = true;
        } else if a == "--trace-steps" {
            if i + 1 >= args.len() {
                eprintln!("sessfork-mcp: --trace-steps requires a value");
                return Err(2);
            }
            i += 1;
            trace_ring_steps = match trace::parse_trace_ring_steps(&args[i]) {
                Ok(n) => n,
                Err(e) => {
                    eprintln!("sessfork-mcp error: {}", e);
                    return Err(2);
                }
            };
            trace_steps_cli_set = true;
        } else if let Some(val) = a.strip_prefix("--toolset=") {
            toolset = match ToolsetMode::parse(val) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("sessfork-mcp error: {}", e);
                    return Err(2);
                }
            };
            toolset_cli_set = true;
        } else if a == "--toolset" {
            if i + 1 >= args.len() {
                eprintln!("sessfork-mcp: --toolset requires a value ('full' or 'core')");
                return Err(2);
            }
            i += 1;
            toolset = match ToolsetMode::parse(&args[i]) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("sessfork-mcp error: {}", e);
                    return Err(2);
                }
            };
            toolset_cli_set = true;
        } else if let Some(val) = a.strip_prefix("--packs=") {
            packs_cli = match packs::parse_packs_spec(val) {
                Ok(p) => Some(p),
                Err(e) => {
                    eprintln!("sessfork-mcp error: {}", e);
                    return Err(2);
                }
            };
        } else if a == "--packs" {
            if i + 1 >= args.len() {
                eprintln!(
                    "sessfork-mcp: --packs requires a value (pack CSV or preset: minimal, research, triage, automation, all)"
                );
                return Err(2);
            }
            i += 1;
            packs_cli = match packs::parse_packs_spec(&args[i]) {
                Ok(p) => Some(p),
                Err(e) => {
                    eprintln!("sessfork-mcp error: {}", e);
                    return Err(2);
                }
            };
        } else if let Some(val) = a.strip_prefix("--deny-packs=") {
            deny_packs_cli = match packs::parse_deny_packs_spec(val) {
                Ok(d) => Some(d),
                Err(e) => {
                    eprintln!("sessfork-mcp error: {}", e);
                    return Err(2);
                }
            };
        } else if a == "--deny-packs" {
            if i + 1 >= args.len() {
                eprintln!("sessfork-mcp: --deny-packs requires a comma-separated pack list");
                return Err(2);
            }
            i += 1;
            deny_packs_cli = match packs::parse_deny_packs_spec(&args[i]) {
                Ok(d) => Some(d),
                Err(e) => {
                    eprintln!("sessfork-mcp error: {}", e);
                    return Err(2);
                }
            };
        } else if a == "--dynamic-packs" {
            dynamic_packs_cli = Some(true);
        } else if a == "--no-dynamic-packs" {
            dynamic_packs_cli = Some(false);
        } else if let Some(val) = a.strip_prefix("--dynamic-packs=") {
            dynamic_packs_cli = match packs::parse_bool_flag(val, "--dynamic-packs") {
                Ok(b) => Some(b),
                Err(e) => {
                    eprintln!("sessfork-mcp error: {}", e);
                    return Err(2);
                }
            };
        } else if let Some(val) = a.strip_prefix("--schema-style=") {
            schema_style_cli = match SchemaStyle::parse(val) {
                Ok(s) => Some(s),
                Err(e) => {
                    eprintln!("sessfork-mcp error: {}", e);
                    return Err(2);
                }
            };
        } else if a == "--schema-style" {
            if i + 1 >= args.len() {
                eprintln!(
                    "sessfork-mcp: --schema-style requires a value ('auto', 'compact', or 'full')"
                );
                return Err(2);
            }
            i += 1;
            schema_style_cli = match SchemaStyle::parse(&args[i]) {
                Ok(s) => Some(s),
                Err(e) => {
                    eprintln!("sessfork-mcp error: {}", e);
                    return Err(2);
                }
            };
        } else {
            eprintln!("sessfork-mcp: unknown argument '{}'", a);
            return Err(2);
        }
        i += 1;
    }

    if packs_cli.is_some() && toolset_cli_set {
        eprintln!("sessfork-mcp error: --packs and --toolset cannot be combined");
        return Err(2);
    }

    if !idle_timeout_cli_set {
        if let Some(raw_env) = env_cfg.idle {
            idle_timeout = match parse_idle_timeout_secs(raw_env) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!(
                        "sessfork-mcp: invalid SESSFORK_MOLI_IDLE_TIMEOUT_SECS: {}",
                        e
                    );
                    return Err(2);
                }
            };
        }
    }

    if !guard_destructive_cli_set {
        if let Some(raw_guard) = env_cfg.guard {
            guard_destructive = match guard::parse_guard_destructive_env(raw_guard) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!(
                        "sessfork-mcp error: invalid SESSFORK_GUARD_DESTRUCTIVE: {}",
                        e
                    );
                    return Err(2);
                }
            };
        }
    }

    if !trace_steps_cli_set {
        if let Some(raw_steps) = env_cfg.trace_steps {
            trace_ring_steps = match trace::parse_trace_ring_steps(raw_steps) {
                Ok(n) => n,
                Err(e) => {
                    eprintln!("sessfork-mcp error: invalid SESSFORK_TRACE_STEPS: {}", e);
                    return Err(2);
                }
            };
        }
    }

    let resolved_packs: Option<ParsedPacks> = if let Some(parsed) = packs_cli {
        Some(parsed)
    } else if toolset_cli_set {
        None
    } else if env_cfg.packs.is_some() && env_cfg.toolset.is_some() {
        eprintln!(
            "sessfork-mcp error: SESSFORK_MCP_PACKS and SESSFORK_MCP_TOOLSET cannot both be set"
        );
        return Err(2);
    } else if let Some(raw_packs) = env_cfg.packs {
        match packs::parse_packs_spec(raw_packs) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!("sessfork-mcp error: invalid SESSFORK_MCP_PACKS: {}", e);
                return Err(2);
            }
        }
    } else {
        if let Some(raw_ts) = env_cfg.toolset {
            toolset = match ToolsetMode::parse(raw_ts) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("sessfork-mcp error: invalid SESSFORK_MCP_TOOLSET: {}", e);
                    return Err(2);
                }
            };
        }
        None
    };

    let denied_packs = if let Some(d) = deny_packs_cli {
        d
    } else if let Some(raw_deny) = env_cfg.deny_packs {
        match packs::parse_deny_packs_spec(raw_deny) {
            Ok(d) => d,
            Err(e) => {
                eprintln!(
                    "sessfork-mcp error: invalid SESSFORK_MCP_DENY_PACKS: {}",
                    e
                );
                return Err(2);
            }
        }
    } else {
        PackSet::EMPTY
    };

    let dynamic_packs = if let Some(b) = dynamic_packs_cli {
        b
    } else if let Some(raw_dyn) = env_cfg.dynamic_packs {
        match packs::parse_bool_flag(raw_dyn, "SESSFORK_MCP_DYNAMIC_PACKS") {
            Ok(b) => b,
            Err(e) => {
                eprintln!("sessfork-mcp error: {}", e);
                return Err(2);
            }
        }
    } else {
        false
    };

    let schema_style = if let Some(s) = schema_style_cli {
        s
    } else if let Some(raw_style) = env_cfg.schema_style {
        match SchemaStyle::parse(raw_style) {
            Ok(s) => s,
            Err(e) => {
                eprintln!(
                    "sessfork-mcp error: invalid SESSFORK_MCP_SCHEMA_STYLE: {}",
                    e
                );
                return Err(2);
            }
        }
    } else {
        SchemaStyle::Auto
    };

    if resolved_packs.is_some_and(|p| p.guard_policy) {
        if guard_destructive_cli_set && !guard_destructive {
            eprintln!(
                "sessfork-mcp error: cannot combine --packs containing 'guard' with --no-guard-destructive"
            );
            return Err(2);
        }
        guard_destructive = true;
    }

    let pack_state = if let Some(parsed) = resolved_packs {
        PackState::new_explicit(
            parsed.tool_packs,
            denied_packs,
            dynamic_packs,
            schema_style,
            guard_destructive,
        )
    } else {
        PackState::new_legacy(
            toolset,
            denied_packs,
            dynamic_packs,
            schema_style,
            guard_destructive,
        )
    };
    let session = McpSession::new(pack_state);

    if let Some(ref raw_url) = cdp_url_arg {
        if let Err(e) = ws_cdp::parse_loopback_cdp_endpoint(raw_url) {
            eprintln!("sessfork-mcp error: {}", e);
            return Err(2);
        }
    }

    let default_home = default_home_dir();
    let out_dir = output_dir.unwrap_or_else(|| {
        if let Some(ref st) = state_arg {
            st.parent()
                .map(|p| p.join("playwright-output"))
                .unwrap_or_else(|| default_home.join(".sessfork").join("playwright-output"))
        } else {
            default_home.join(".sessfork").join("playwright-output")
        }
    });
    let profiles_dir = profile::resolve_profiles_dir(profiles_dir_arg, &out_dir, &default_home);

    let preloaded_profile = if let Some(ref prof_name) = default_profile_arg {
        match profile::load_named_profile(&profiles_dir, prof_name) {
            Ok(loaded) => Some(loaded),
            Err(e) => {
                eprintln!("sessfork-mcp error: {}", e);
                return Err(2);
            }
        }
    } else {
        None
    };
    let default_profile_has_launcher = preloaded_profile
        .as_ref()
        .is_some_and(|p| p.config.launcher.is_some());

    let moli_bin = if cdp_url_arg.is_some() {
        None
    } else if default_profile_has_launcher && moli_arg.is_none() {
        // Profile declares its own `attach`/`spawn`/`http` launcher; Moli is optional.
        find_moli_binary(None).ok()
    } else {
        match find_moli_binary(moli_arg.as_deref()) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!("sessfork-mcp error: {}", e);
                return Err(1);
            }
        }
    };

    Ok(ParsedCli {
        cfg: BrowserConfig {
            moli_bin,
            cdp_url: cdp_url_arg,
            initial_storage_state: state_arg,
            output_dir: out_dir,
            profiles_dir,
            default_profile: default_profile_arg,
            block_private_networks,
            upload_roots,
            max_upload_bytes,
            enable_layout,
            default_compact,
            default_diff,
            guard_destructive,
            idle_timeout,
            headed_browser,
            handoff_enabled,
            handoff_timeout,
            trace_ring_steps,
        },
        preloaded_profile,
        session,
    })
}

enum StdinEvent {
    Line(String),
    Eof,
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();

    // Auto-detect Chrome/Edge Native Messaging host launch (argv[1] is `chrome-extension://<id>/`
    // or Windows passes `--parent-window=<hwnd>`), as well as explicit subcommands.
    if let Some(first) = args.first() {
        if first == "serve-api" {
            process::exit(api_server::run_serve_api(&args[1..]));
        }
        if first == "native-host" {
            process::exit(native_host::run_stdio_native_host(&args[1..]));
        }
        if first.starts_with("chrome-extension://")
            || args.iter().any(|a| a.starts_with("--parent-window="))
        {
            process::exit(native_host::run_stdio_native_host(&args));
        }
        if first == "register-host" {
            process::exit(native_host::run_register_host(&args[1..]));
        }
        if first == "setup" {
            process::exit(native_host::run_setup_mcp(&args[1..]));
        }
    }

    let ParsedCli {
        cfg,
        preloaded_profile,
        mut session,
    } = match parse_cli_args(&args) {
        Ok(parsed) => parsed,
        Err(code) => process::exit(code),
    };

    install_mcp_shutdown_signal_handlers();

    let mut manager = BrowserManager::new_with_default_profile(cfg, preloaded_profile);
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    let (tx, rx) = mpsc::sync_channel::<StdinEvent>(16);
    thread::spawn(move || {
        let stdin = io::stdin();
        for line_res in stdin.lock().lines() {
            match line_res {
                Ok(line) => {
                    if tx.send(StdinEvent::Line(line)).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = tx.send(StdinEvent::Eof);
    });

    loop {
        if mcp_shutdown_requested() {
            break;
        }
        let event = match manager.next_idle_deadline() {
            Some(deadline) => {
                let wait = deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(100));
                if wait.is_zero() {
                    manager.reap_if_idle(Instant::now());
                    continue;
                }
                match rx.recv_timeout(wait) {
                    Ok(ev) => ev,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        manager.reap_if_idle(Instant::now());
                        continue;
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => StdinEvent::Eof,
                }
            }
            None => match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(ev) => ev,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => StdinEvent::Eof,
            },
        };

        let line = match event {
            StdinEvent::Line(l) => l,
            StdinEvent::Eof => break,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {}", e) }
                });
                let _ = writeln!(out, "{}", err_resp);
                let _ = out.flush();
                continue;
            }
        };

        let (resp_opt, notifications) =
            mcp::handle_jsonrpc_message_with_session(&msg, &mut manager, &mut session);
        let mut write_failed = false;
        if let Some(resp) = resp_opt {
            if let Ok(s) = serde_json::to_string(&resp) {
                if writeln!(out, "{}", s).is_err() || out.flush().is_err() {
                    write_failed = true;
                }
            }
        }
        if write_failed {
            break;
        }
        for notif in notifications {
            if let Ok(s) = serde_json::to_string(&notif) {
                if writeln!(out, "{}", s).is_err() || out.flush().is_err() {
                    write_failed = true;
                    break;
                }
            }
        }
        if write_failed {
            break;
        }
    }
    // Dropping `manager` closes FD 3 -> sends EOF to `moli serve --remote-debugging-pipe` -> clean exit.
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::Path;

    #[test]
    fn includes_official_windows_moli_installer_bin_path() {
        let base = Path::new("/tmp/fake_local_app_data");
        let cands = local_app_data_moli_candidates(base);
        assert_eq!(
            cands.first().cloned(),
            Some(base.join("Moli").join("bin").join("moli.exe"))
        );
    }

    #[test]
    fn parse_args_enables_compact_and_diff_flags_with_cdp_url() {
        let args: Vec<String> = vec![
            "--cdp-url=http://127.0.0.1:9222".to_string(),
            "--compact".to_string(),
            "--diff".to_string(),
        ];
        let cfg = parse_args(&args).expect("valid args");
        assert!(cfg.default_compact);
        assert!(cfg.default_diff);
        assert!(!cfg.enable_layout);
        assert_eq!(cfg.cdp_url.as_deref(), Some("http://127.0.0.1:9222"));

        // Negative control: omitted flags stay false for full backward compatibility.
        let base_args: Vec<String> = vec!["--cdp-url=http://127.0.0.1:9222".to_string()];
        let base_cfg = parse_args(&base_args).expect("base args");
        assert!(!base_cfg.default_compact);
        assert!(!base_cfg.default_diff);
        assert!(base_cfg.upload_roots.is_empty());
        assert_eq!(base_cfg.max_upload_bytes, storage::DEFAULT_MAX_UPLOAD_BYTES);

        // Repeatable --upload-root & --max-upload-mb parsing + invalid rejections.
        let upload_args: Vec<String> = vec![
            "--cdp-url=http://127.0.0.1:9222".to_string(),
            "--upload-root=/tmp/drafts".to_string(),
            "--upload-root".to_string(),
            "/tmp/evidence".to_string(),
            "--max-upload-mb=500".to_string(),
        ];
        let upload_cfg = parse_args(&upload_args).expect("upload roots parsed");
        assert_eq!(
            upload_cfg.upload_roots,
            vec![PathBuf::from("/tmp/drafts"), PathBuf::from("/tmp/evidence")]
        );
        assert_eq!(upload_cfg.max_upload_bytes, 500 * 1024 * 1024);
        assert!(parse_args(&[
            "--cdp-url=http://127.0.0.1:9222".to_string(),
            "--upload-root=".to_string(),
        ])
        .is_err());
        for bad_mb in ["0", "99999", "abc"] {
            assert!(parse_args(&[
                "--cdp-url=http://127.0.0.1:9222".to_string(),
                format!("--max-upload-mb={}", bad_mb),
            ])
            .is_err());
        }
    }

    #[test]
    fn parse_args_with_env_supports_idle_timeout_and_rejects_invalid_values() {
        let base = vec!["--cdp-url=http://127.0.0.1:9222".to_string()];
        let default_cfg = parse_args_with_env(&base, None, None).expect("default idle timeout");
        assert_eq!(
            default_cfg.idle_timeout,
            Some(std::time::Duration::from_secs(
                DEFAULT_IDLE_TIMEOUT_SECS
            ))
        );

        let env_cfg = parse_args_with_env(&base, Some("45"), None).expect("env idle timeout");
        assert_eq!(
            env_cfg.idle_timeout,
            Some(std::time::Duration::from_secs(45))
        );

        let mut cli_args = base.clone();
        cli_args.push("--idle-timeout-secs=120".to_string());
        let cli_cfg = parse_args_with_env(&cli_args, Some("45"), None).expect("cli overrides env");
        assert_eq!(
            cli_cfg.idle_timeout,
            Some(std::time::Duration::from_secs(120))
        );

        let zero_args = vec![
            "--cdp-url=http://127.0.0.1:9222".to_string(),
            "--idle-timeout-secs".to_string(),
            "0".to_string(),
        ];
        let zero_cfg = parse_args_with_env(&zero_args, None, None).expect("0 disables idle reaper");
        assert_eq!(zero_cfg.idle_timeout, None);

        for bad in ["", "-1", "86401", "abc"] {
            assert!(parse_args_with_env(&base, Some(bad), None).is_err());
            assert!(parse_args_with_env(
                &[
                    "--cdp-url=http://127.0.0.1:9222".to_string(),
                    format!("--idle-timeout-secs={}", bad),
                ],
                None,
                None
            )
            .is_err());
        }

        // CLI override succeeds even when env var is invalid, and --help succeeds too.
        assert_eq!(
            parse_args_with_env(&cli_args, Some("invalid-env"), None)
                .expect("cli overrides invalid env")
                .idle_timeout,
            Some(std::time::Duration::from_secs(120))
        );
        assert_eq!(
            parse_args_with_env(&["--help".to_string()], Some("invalid-env"), None).err(),
            Some(0)
        );
        assert_eq!(
            parse_args_with_env(&["--idle-timeout-secs".to_string()], None, None).err(),
            Some(2)
        );
    }

    #[test]
    fn parse_args_validates_profile_and_block_private_networks_flags() {
        let tmp_root =
            std::env::temp_dir().join(format!("sessfork_main_profile_test_{}", std::process::id()));
        let pdir = tmp_root.join("profiles").join("us-qa");
        std::fs::create_dir_all(&pdir).expect("mkdir profile");
        std::fs::write(
            pdir.join("profile.json"),
            r#"{"schemaVersion":1,"name":"us-qa","timezone":"America/New_York","locale":"en-US"}"#,
        )
        .expect("write profile.json");

        let ok_args = vec![
            "--cdp-url=http://127.0.0.1:9222".to_string(),
            format!("--profiles-dir={}", tmp_root.join("profiles").display()),
            "--profile=us-qa".to_string(),
            "--block-private-networks".to_string(),
        ];
        let cfg = parse_args_with_env(&ok_args, None, None).expect("valid profile args");
        assert_eq!(cfg.default_profile.as_deref(), Some("us-qa"));
        assert!(cfg.block_private_networks);

        for bad_prof in ["../pwn", "default", "missing-profile"] {
            let err = parse_args_with_env(
                &[
                    "--cdp-url=http://127.0.0.1:9222".to_string(),
                    format!("--profiles-dir={}", tmp_root.join("profiles").display()),
                    format!("--profile={}", bad_prof),
                ],
                None,
                None,
            )
            .err();
            assert_eq!(err, Some(2), "expected exit 2 for --profile={}", bad_prof);
        }

        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    #[test]
    fn parse_args_validates_handoff_flags() {
        let fake_bin =
            std::env::temp_dir().join(format!("sessfork_main_headed_dummy_{}", std::process::id()));
        std::fs::write(&fake_bin, b"dummy").expect("write dummy headed bin");

        let ok_args = vec![
            "--cdp-url=http://127.0.0.1:9222".to_string(),
            format!("--headed-browser={}", fake_bin.display()),
            "--no-handoff".to_string(),
            "--handoff-timeout-secs=120".to_string(),
        ];
        let cfg = parse_args_with_env(&ok_args, None, None).expect("valid handoff flags");
        assert_eq!(cfg.headed_browser.as_deref(), Some(fake_bin.as_path()));
        assert!(!cfg.handoff_enabled);
        assert_eq!(cfg.handoff_timeout, std::time::Duration::from_secs(120));

        for bad in [
            "--handoff-timeout-secs=0",
            "--handoff-timeout-secs=59",
            "--handoff-timeout-secs=3601",
            "--headed-browser=",
            "--headed-browser=/nonexistent_sessfork_headed_bin_12345",
        ] {
            let err = parse_args_with_env(
                &[
                    "--cdp-url=http://127.0.0.1:9222".to_string(),
                    bad.to_string(),
                ],
                None,
                None,
            )
            .err();
            assert_eq!(err, Some(2), "expected exit 2 for {}", bad);
        }

        let _ = std::fs::remove_file(&fake_bin);
    }

    #[test]
    fn parse_args_supports_guard_destructive_cli_and_env_fail_closed() {
        let base = vec!["--cdp-url=http://127.0.0.1:9222".to_string()];
        assert!(
            !parse_args_with_env(&base, None, None)
                .unwrap()
                .guard_destructive
        );

        // Bare flag must NOT swallow the following flag (--compact).
        let bare = vec![
            "--cdp-url=http://127.0.0.1:9222".to_string(),
            "--guard-destructive".to_string(),
            "--compact".to_string(),
        ];
        let bare_cfg = parse_args_with_env(&bare, None, None).expect("bare guard flag");
        assert!(bare_cfg.guard_destructive);
        assert!(bare_cfg.default_compact);

        for (flag, expected) in [
            ("--guard-destructive=true", true),
            ("--guard-destructive=1", true),
            ("--guard-destructive=on", true),
            ("--guard-destructive=yes", true),
            ("--guard-destructive=false", false),
            ("--guard-destructive=0", false),
            ("--guard-destructive=off", false),
            ("--guard-destructive=no", false),
            ("--no-guard-destructive", false),
        ] {
            let cfg = parse_args_with_env(
                &[
                    "--cdp-url=http://127.0.0.1:9222".to_string(),
                    flag.to_string(),
                ],
                None,
                Some("true"),
            )
            .expect("valid flag");
            assert_eq!(cfg.guard_destructive, expected, "flag={}", flag);
        }

        assert!(
            parse_args_with_env(&base, None, Some("yes"))
                .unwrap()
                .guard_destructive
        );
        assert!(
            !parse_args_with_env(&base, None, Some("off"))
                .unwrap()
                .guard_destructive
        );

        // CLI overrides invalid env var.
        assert!(
            parse_args_with_env(
                &[
                    "--cdp-url=http://127.0.0.1:9222".to_string(),
                    "--guard-destructive".to_string(),
                ],
                None,
                Some("invalid-env")
            )
            .unwrap()
            .guard_destructive
        );

        for bad in ["", "maybe", "2"] {
            assert_eq!(parse_args_with_env(&base, None, Some(bad)).err(), Some(2));
            assert_eq!(
                parse_args_with_env(
                    &[
                        "--cdp-url=http://127.0.0.1:9222".to_string(),
                        format!("--guard-destructive={}", bad),
                    ],
                    None,
                    None
                )
                .err(),
                Some(2)
            );
        }
    }

    #[test]
    fn parse_args_supports_trace_steps_cli_and_env_fail_closed() {
        let base = vec!["--cdp-url=http://127.0.0.1:9222".to_string()];
        assert_eq!(
            parse_args_with_all_env(&base, None, None, None)
                .unwrap()
                .trace_ring_steps,
            trace::DEFAULT_TRACE_RING_STEPS
        );
        assert_eq!(
            parse_args_with_all_env(&base, None, None, Some("512"))
                .unwrap()
                .trace_ring_steps,
            512
        );
        assert_eq!(
            parse_args_with_all_env(
                &[
                    "--cdp-url=http://127.0.0.1:9222".to_string(),
                    "--trace-steps=256".to_string(),
                ],
                None,
                None,
                Some("invalid-env"),
            )
            .unwrap()
            .trace_ring_steps,
            256
        );
        assert_eq!(
            parse_args_with_all_env(
                &[
                    "--cdp-url=http://127.0.0.1:9222".to_string(),
                    "--trace-steps".to_string(),
                    "32".to_string(),
                ],
                None,
                None,
                None,
            )
            .unwrap()
            .trace_ring_steps,
            32
        );

        assert_eq!(
            parse_args_with_all_env(
                &[
                    "--cdp-url=http://127.0.0.1:9222".to_string(),
                    "--trace-steps".to_string(),
                ],
                None,
                None,
                None,
            )
            .err(),
            Some(2)
        );
        for bad in ["", "0", "-1", "1025", "abc"] {
            assert_eq!(
                parse_args_with_all_env(&base, None, None, Some(bad)).err(),
                Some(2)
            );
            assert_eq!(
                parse_args_with_all_env(
                    &[
                        "--cdp-url=http://127.0.0.1:9222".to_string(),
                        format!("--trace-steps={}", bad),
                    ],
                    None,
                    None,
                    None,
                )
                .err(),
                Some(2)
            );
        }
    }

    #[test]
    fn parse_args_supports_toolset_cli_and_env_fail_closed() {
        let base = vec!["--cdp-url=http://127.0.0.1:9222".to_string()];
        assert!(
            !parse_cli_args_with_env(&base, &CliEnv::default())
                .unwrap()
                .session
                .pack_state
                .uses_legacy_core_manifest()
        );
        assert!(
            parse_cli_args_with_env(
                &base,
                &CliEnv {
                    toolset: Some("core"),
                    ..CliEnv::default()
                },
            )
            .unwrap()
            .session
            .pack_state
            .uses_legacy_core_manifest()
        );
        assert!(
            parse_cli_args_with_env(
                &[
                    "--cdp-url=http://127.0.0.1:9222".to_string(),
                    "--toolset=core".to_string(),
                ],
                &CliEnv {
                    toolset: Some("invalid-env"),
                    ..CliEnv::default()
                },
            )
            .unwrap()
            .session
            .pack_state
            .uses_legacy_core_manifest()
        );
        assert_eq!(
            parse_args_with_all_env_ext(&base, None, None, None, Some("bogus")).err(),
            Some(2)
        );
    }

    #[test]
    fn parse_args_allows_launcher_profile_without_cdp_url_or_explicit_moli() {
        let tmp_root = std::env::temp_dir().join(format!(
            "sessfork_main_launcher_profile_{}",
            std::process::id()
        ));
        let pdir = tmp_root.join("profiles").join("fp-demo");
        std::fs::create_dir_all(&pdir).expect("mkdir profile");
        std::fs::write(
            pdir.join("profile.json"),
            r#"{
              "schemaVersion": 1,
              "name": "fp-demo",
              "emulation": "passthrough",
              "launcher": { "driver": "attach", "cdpUrl": "http://127.0.0.1:9222" }
            }"#,
        )
        .expect("write launcher profile.json");

        let cfg = parse_args_with_env(
            &[
                format!("--profiles-dir={}", tmp_root.join("profiles").display()),
                "--profile=fp-demo".to_string(),
            ],
            None,
            None,
        )
        .expect("launcher profile parses without --cdp-url");
        assert_eq!(cfg.default_profile.as_deref(), Some("fp-demo"));

        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    #[test]
    fn parse_cli_args_supports_packs_deny_dynamic_schema_style_and_fail_closed_conflicts() {
        let base = vec!["--cdp-url=http://127.0.0.1:9222".to_string()];

        // 1. Default (no packs/toolset): legacy full verbose, dynamic off, guard off.
        let default_parsed =
            parse_cli_args_with_env(&base, &CliEnv::default()).expect("default parsed");
        assert!(!default_parsed.cfg.guard_destructive);
        assert!(!default_parsed.session.pack_state.dynamic_packs());
        assert!(!default_parsed.session.pack_state.use_compact_schemas());
        assert_eq!(
            default_parsed.session.pack_state.active_packs(),
            PackSet::ALL_TOOL_PACKS
        );

        // 2. --packs triage enables guard_destructive, compact schemas, and core+extract+handoff.
        let triage = parse_cli_args_with_env(
            &[
                "--cdp-url=http://127.0.0.1:9222".to_string(),
                "--packs=triage".to_string(),
                "--deny-packs".to_string(),
                "eval".to_string(),
                "--dynamic-packs".to_string(),
            ],
            &CliEnv::default(),
        )
        .expect("triage parsed");
        assert!(triage.cfg.guard_destructive);
        assert!(triage.session.pack_state.dynamic_packs());
        assert!(triage.session.pack_state.use_compact_schemas());
        assert!(triage
            .session
            .pack_state
            .active_packs()
            .contains(packs::PackId::Handoff));
        assert!(triage
            .session
            .pack_state
            .denied_packs()
            .contains(packs::PackId::Eval));

        // 3. Env vars work when CLI flags omitted; CLI overrides invalid env.
        let env_parsed = parse_cli_args_with_env(
            &base,
            &CliEnv {
                packs: Some("research,guard"),
                deny_packs: Some("eval,webmcp"),
                dynamic_packs: Some("1"),
                schema_style: Some("full"),
                ..CliEnv::default()
            },
        )
        .expect("env packs parsed");
        assert!(env_parsed.cfg.guard_destructive);
        assert!(env_parsed.session.pack_state.dynamic_packs());
        assert!(!env_parsed.session.pack_state.use_compact_schemas());
        assert!(env_parsed
            .session
            .pack_state
            .active_packs()
            .contains(packs::PackId::Extract));
        assert!(env_parsed
            .session
            .pack_state
            .denied_packs()
            .contains(packs::PackId::WebMcp));

        let cli_override = parse_cli_args_with_env(
            &[
                "--cdp-url=http://127.0.0.1:9222".to_string(),
                "--packs=core".to_string(),
                "--no-dynamic-packs".to_string(),
                "--schema-style=compact".to_string(),
            ],
            &CliEnv {
                toolset: Some("invalid-env"),
                dynamic_packs: Some("invalid-env"),
                schema_style: Some("invalid-env"),
                ..CliEnv::default()
            },
        )
        .expect("cli overrides env");
        assert!(!cli_override.session.pack_state.dynamic_packs());
        assert!(cli_override.session.pack_state.use_compact_schemas());

        // 4. Fail-closed exit code 2 on --packs + --toolset conflict (CLI+CLI and env+env),
        //    --deny-packs core, unknown packs, invalid schema-style/dynamic-packs, and missing values.
        let fail_cases: Vec<(Vec<&str>, CliEnv<'_>)> = vec![
            (
                vec!["--cdp-url=http://127.0.0.1:9222", "--packs=core", "--toolset=core"],
                CliEnv::default(),
            ),
            (
                vec!["--cdp-url=http://127.0.0.1:9222"],
                CliEnv {
                    packs: Some("core"),
                    toolset: Some("core"),
                    ..CliEnv::default()
                },
            ),
            (
                vec!["--cdp-url=http://127.0.0.1:9222", "--deny-packs=core"],
                CliEnv::default(),
            ),
            (
                vec!["--cdp-url=http://127.0.0.1:9222", "--deny-packs=eval,core"],
                CliEnv::default(),
            ),
            (
                vec!["--cdp-url=http://127.0.0.1:9222", "--packs=doesnotexist"],
                CliEnv::default(),
            ),
            (
                vec!["--cdp-url=http://127.0.0.1:9222", "--packs"],
                CliEnv::default(),
            ),
            (
                vec!["--cdp-url=http://127.0.0.1:9222", "--deny-packs"],
                CliEnv::default(),
            ),
            (
                vec!["--cdp-url=http://127.0.0.1:9222", "--schema-style=verbose"],
                CliEnv::default(),
            ),
            (
                vec!["--cdp-url=http://127.0.0.1:9222", "--dynamic-packs=maybe"],
                CliEnv::default(),
            ),
            (
                vec![
                    "--cdp-url=http://127.0.0.1:9222",
                    "--packs=triage",
                    "--no-guard-destructive",
                ],
                CliEnv::default(),
            ),
        ];
        for (raw_args, env_cfg) in fail_cases {
            let owned: Vec<String> = raw_args.iter().map(|s| s.to_string()).collect();
            assert_eq!(
                parse_cli_args_with_env(&owned, &env_cfg).err(),
                Some(2),
                "expected exit 2 for {:?}",
                raw_args
            );
        }
    }
}
