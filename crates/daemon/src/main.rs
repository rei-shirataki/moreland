// SPDX-License-Identifier: Apache-2.0

//! Moreland daemon.
//!
//!   moreland                 watch for the tablet; stream whenever it is plugged in
//!   moreland --once          stream one session, then exit
//!   moreland --seconds N     stop after N seconds (implies --once, --stats)
//!   moreland stop|start|status
//!                            control the running daemon; see `control`
//!
//! Plug the tablet in and a virtual monitor appears; unplug it and the monitor
//! disappears. No commands in between.

mod control;
mod discovery;
mod display;
mod inflight;
mod output;
mod session;
mod touch;
mod tracker;

use anyhow::{Context, Result};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracker::DeviceTracker;

/// Exit statuses that restarting cannot fix. The systemd unit lists all of them in
/// `RestartPreventExitStatus=`, so it gives up instead of relaunching every
/// `RestartSec` for as long as the session lasts.
const EXIT_USAGE: i32 = 2;
const EXIT_UNSUPPORTED: i32 = 3;
/// Another daemon owns the control socket (and so the tablet).
const EXIT_ALREADY_RUNNING: i32 = 4;

#[derive(Debug)]
struct Args {
    config: session::Config,
    once: bool,
    seconds: Option<u64>,
}

/// What the command line asked for.
#[derive(Debug)]
enum Command {
    Run(Args),
    PrintRule(session::Config),
    Help,
    /// Talk to the daemon that is already running.
    Control(control::Request),
    /// Pair with a tablet over Wi-Fi.
    Pair {
        code: String,
        address: Option<std::net::SocketAddr>,
    },
    /// List paired tablets.
    Devices,
}

/// Parse the command line, rejecting anything not understood.
///
/// Silently falling back is worse than refusing here: a typo like
/// `--bitrate=8000` or `--fps abc` used to run with a default the user never
/// chose — and `--fps abc` even marked it explicit, overriding device tuning.
/// Both `--flag value` and `--flag=value` are accepted.
fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Command, String> {
    let mut args = args.into_iter().peekable();
    if let Some(request) = args.peek().and_then(|a| control::Request::parse(a)) {
        let word = args.next().unwrap();
        if let Some(extra) = args.next() {
            return Err(format!(
                "`moreland {word}` takes no arguments, got {extra:?}"
            ));
        }
        return Ok(Command::Control(request));
    }

    match args.peek().map(String::as_str) {
        Some("pair") => {
            args.next();
            let mut code = None;
            let mut address = None;
            while let Some(arg) = args.next() {
                if arg == "--address" {
                    let value = args.next().ok_or("--address needs a value")?;
                    // Accept a bare IP; the app's port is fixed.
                    let parsed = value
                        .parse::<std::net::SocketAddr>()
                        .or_else(|_| {
                            value
                                .parse::<std::net::IpAddr>()
                                .map(|ip| std::net::SocketAddr::new(ip, protocol::DIRECT_PORT))
                        })
                        .map_err(|_| format!("--address {value:?} is not an IP address"))?;
                    address = Some(parsed);
                } else if code.is_none() && !arg.starts_with("--") {
                    code = Some(arg);
                } else {
                    return Err(format!("unexpected argument {arg:?} for `pair`"));
                }
            }
            let code = code.ok_or("`moreland pair` needs the code shown on the tablet")?;
            return Ok(Command::Pair { code, address });
        }
        Some("devices") => {
            args.next();
            if let Some(extra) = args.next() {
                return Err(format!(
                    "`moreland devices` takes no arguments, got {extra:?}"
                ));
            }
            return Ok(Command::Devices);
        }
        _ => {}
    }

    let mut config = session::Config::default();
    let mut once = false;
    let mut seconds = None;
    let mut print_rule = false;
    let (mut width, mut height) = (None, None);

    let mut it = args;
    while let Some(arg) = it.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => {
                (flag.to_string(), Some(value.to_string()))
            }
            _ => (arg.clone(), None),
        };
        let mut value = || -> Result<String, String> {
            inline
                .clone()
                .or_else(|| it.next())
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        let takes_value = matches!(
            flag.as_str(),
            "--width"
                | "--height"
                | "--max-width"
                | "--fps"
                | "--bitrate"
                | "--max-in-flight"
                | "--target-usage"
                | "--position"
                | "--position-y"
                | "--scale"
                | "--transform"
                | "--output-name"
                | "--seconds"
        );
        if !takes_value && inline.is_some() {
            return Err(format!("{flag} does not take a value"));
        }

        match flag.as_str() {
            "--width" => width = Some(even_dimension(&flag, &value()?)?),
            "--height" => height = Some(even_dimension(&flag, &value()?)?),
            "--max-width" => config.max_width = number(&flag, &value()?, 2, u32::MAX)?,
            "--native" => config.max_width = u32::MAX,
            "--fps" => {
                config.fps = number(&flag, &value()?, 1, 1000)?;
                config.fps_explicit = true;
            }
            "--bitrate" => {
                config.bitrate_kbps = number(&flag, &value()?, 1, u32::MAX)?;
                config.bitrate_explicit = true;
            }
            "--max-in-flight" => {
                config.max_in_flight = number(&flag, &value()?, 1, 64)? as usize;
                config.max_in_flight_explicit = true;
            }
            "--cavlc" => config.cabac = false,
            "--target-usage" => config.target_usage = number(&flag, &value()?, 1, 7)?,
            "--position" => config.position_x = number(&flag, &value()?, i32::MIN, i32::MAX)?,
            "--position-y" => config.position_y = number(&flag, &value()?, i32::MIN, i32::MAX)?,
            "--scale" => {
                let text = value()?;
                config.scale = text
                    .parse::<f64>()
                    .ok()
                    .filter(|v| (0.5..=4.0).contains(v))
                    .ok_or_else(|| format!("--scale {text:?} must be a number in 0.5..4"))?;
            }
            "--transform" => config.transform = number(&flag, &value()?, 0, 7)?,
            "--print-rule" => print_rule = true,
            "--output-name" => {
                let name = value()?;
                // The name is spliced into `hyprctl keyword monitor` rules,
                // which are comma-separated.
                if name.is_empty() || name.contains(',') || name.contains(char::is_whitespace) {
                    return Err(format!(
                        "--output-name {name:?} must be non-empty, without commas or spaces"
                    ));
                }
                config.output_name = name;
            }
            "--show-cursor" => config.paint_cursor = true,
            "--no-touch" => config.touch = false,
            "--once" => once = true,
            "--stats" => config.stats = true,
            "--seconds" => {
                seconds = Some(number(&flag, &value()?, 1, u64::MAX)?);
                once = true;
                config.stats = true;
            }
            "--help" | "-h" => return Ok(Command::Help),
            other => return Err(format!("unknown argument {other:?}")),
        }
    }

    // A half-specified size would silently distort the aspect ratio.
    config.resolution = match (width, height) {
        (Some(w), Some(h)) => Some((w, h)),
        (Some(_), None) | (None, Some(_)) => {
            return Err("--width and --height must be given together".to_string())
        }
        (None, None) => None,
    };

    if print_rule {
        return Ok(Command::PrintRule(config));
    }

    Ok(Command::Run(Args {
        config,
        once,
        seconds,
    }))
}

/// `moreland pair`: find the tablet that is showing a code, and pair with it.
fn pair(code: &str, address: Option<std::net::SocketAddr>) -> Result<()> {
    let dir = transport::tls::Identity::default_dir()?;
    let identity = transport::tls::Identity::load_or_create(&dir)?;
    let mut store = transport::trust::TrustStore::load(&dir)?;
    let (addr, name) = match address {
        Some(addr) => (addr, addr.ip().to_string()),
        None => {
            println!("looking for a tablet that is showing a pairing code…");
            let discovery = discovery::Discovery::start()?;
            let found = discovery
                .wait_for_pairing(Duration::from_secs(10))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "no tablet is showing a pairing code. Open the Moreland app, or \
                         pass --address <ip> if discovery does not work on this network"
                    )
                })?;
            (found.addr, found.name)
        }
    };
    let fp = transport::pairing::pair(addr, &identity, code, &mut store, &name)?;
    println!(
        "paired with {name} ({}). It connects automatically when its app is open.",
        &transport::tls::fingerprint_hex(&fp)[..16]
    );
    Ok(())
}

/// Render the effective display configuration as compositor configuration.
///
/// This is the single source of truth for the `monitor=` line in
/// `hyprland.conf` and the `hl.monitor` call in `hyprland.lua`: the same
/// [`display::Layout`] that shapes the output on connect prints the static rule
/// a config reload falls back to.
fn print_layout(config: &session::Config) -> Result<String> {
    let mode = match config.resolution {
        Some(mode) => mode,
        None => {
            let serial = transport::adb::devices()?
                .into_iter()
                .next()
                .context(
                    "no tablet attached; pass --width and --height to print a rule without one",
                )?
                .serial;
            let panel = transport::adb::display_size(&serial)?;
            display::panel_mode(panel, config.max_width)
        }
    };

    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = format!("moreland {}", shell_join(&args));
    Ok(config.layout(mode).config_snippet(command.trim_end()))
}

/// Join arguments into one line a shell splits back into the same arguments.
fn shell_join(args: &[String]) -> String {
    args.iter()
        .map(|arg| {
            let plain = !arg.is_empty()
                && arg.chars().all(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(c, '-' | '_' | '.' | ',' | '/' | ':' | '=' | '@' | '+')
                });
            if plain {
                arg.clone()
            } else {
                format!("'{}'", arg.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn even_dimension(flag: &str, value: &str) -> Result<u32, String> {
    let parsed = number(flag, value, 2, u32::from(u16::MAX))?;
    if !parsed.is_multiple_of(2) {
        return Err(format!("{flag}: {parsed} must be an even number (NV12)"));
    }
    Ok(parsed)
}

fn number<T>(flag: &str, value: &str, min: T, max: T) -> Result<T, String>
where
    T: std::str::FromStr + PartialOrd + std::fmt::Display,
{
    let parsed: T = value
        .parse()
        .map_err(|_| format!("{flag}: {value:?} is not a number"))?;
    if parsed < min || parsed > max {
        return Err(format!("{flag}: {value} is out of range ({min}..={max})"));
    }
    Ok(parsed)
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = match parse_args(std::env::args().skip(1)) {
        Ok(Command::Run(args)) => args,
        Ok(Command::PrintRule(config)) => match print_layout(&config) {
            Ok(rule) => {
                print!("{rule}");
                return Ok(());
            }
            Err(e) => {
                eprintln!("moreland: {e:#}");
                std::process::exit(1);
            }
        },
        Ok(Command::Help) => {
            println!("{}", include_str!("usage.txt"));
            return Ok(());
        }
        Ok(Command::Pair { code, address }) => match pair(&code, address) {
            Ok(()) => return Ok(()),
            Err(e) => {
                eprintln!("moreland: {e:#}");
                std::process::exit(1);
            }
        },
        Ok(Command::Devices) => {
            let dir = transport::tls::Identity::default_dir()?;
            let store = transport::trust::TrustStore::load(&dir)?;
            if store.entries().is_empty() {
                println!("no paired tablets; run `moreland pair <code>`");
            }
            for (fp, name) in store.entries() {
                println!("{}  {name}", &transport::tls::fingerprint_hex(fp)[..16]);
            }
            return Ok(());
        }
        Ok(Command::Control(request)) => match control::send(request) {
            Ok(reply) => {
                println!("{reply}");
                return Ok(());
            }
            Err(e) => {
                eprintln!("moreland: {e:#}");
                std::process::exit(1);
            }
        },
        Err(e) => {
            eprintln!("moreland: {e}\nTry `moreland --help`.");
            std::process::exit(EXIT_USAGE);
        }
    };

    // Refuse to start rather than discovering this once per device event. The
    // compositor cannot change under a running daemon — the unit is
    // PartOf=graphical-session.target — so an unsupported one is fatal, not
    // transient, and the retry backoff would otherwise spin on it for as long
    // as the session lasts.
    let compositor = output::Compositor::detect();
    if let Err(e) = compositor.ensure_supported() {
        tracing::error!("{e:#}");
        std::process::exit(EXIT_UNSUPPORTED);
    }
    tracing::info!("compositor: {}", compositor.name());

    let shutdown = Arc::new(AtomicBool::new(false));
    // Ends the current session only. `moreland stop` sets it alone; anything
    // that sets `shutdown` sets it too.
    let session_stop = Arc::new(AtomicBool::new(false));

    // SIGTERM matters here: systemd uses it to stop the service, and the
    // virtual output must come down cleanly or Hyprland is left with a
    // phantom monitor.
    for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        signal_hook::flag::register(signal, Arc::clone(&shutdown))?;
        signal_hook::flag::register(signal, Arc::clone(&session_stop))?;
    }

    if let Some(seconds) = args.seconds {
        let shutdown = Arc::clone(&shutdown);
        let session_stop = Arc::clone(&session_stop);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(seconds));
            shutdown.store(true, Ordering::Relaxed);
            session_stop.store(true, Ordering::Relaxed);
        });
    }

    let control = Arc::new(control::Control::new(Arc::clone(&session_stop)));
    // A one-off run is not the daemon and does not answer `moreland stop`.
    let _control_server = if args.once {
        None
    } else {
        match control::serve(Arc::clone(&control)) {
            Ok(server) => Some(server),
            Err(e) => {
                tracing::error!("{e:#}");
                std::process::exit(EXIT_ALREADY_RUNNING);
            }
        }
    };

    let mut tracker = DeviceTracker::connect()?;
    tracing::info!("watching for devices");

    let mut consecutive_failures = 0u32;
    let mut announced_idle = false;
    // USB tablets come from adb; tablets on Wi-Fi are found over mDNS and
    // reached directly. Only paired ones are offered.
    // The last adb device list we were told about.
    //
    // This must persist across iterations. `next_update` only returns when the
    // list *changes*, so after a session ends for any reason other than the
    // device vanishing — a dropped socket, the app being closed, a compositor
    // hiccup — no further update is ever sent. Blocking on one there strands
    // the daemon: alive, connected, and silently never retrying.
    let mut adb_devices: Vec<tracker::Device> = Vec::new();
    let discovery = match discovery::Discovery::start() {
        Ok(discovery) => Some(discovery),
        Err(e) => {
            tracing::warn!("Wi-Fi discovery is off: {e:#}");
            None
        }
    };
    let mut seen_discovery_rev = discovery.as_ref().map_or(0, discovery::Discovery::revision);
    let trust_dir = transport::tls::Identity::default_dir().ok();

    while !shutdown.load(Ordering::Relaxed) {
        let current_discovery_rev = discovery.as_ref().map_or(0, discovery::Discovery::revision);
        let discovery_changed = current_discovery_rev != seen_discovery_rev;
        if discovery_changed {
            seen_discovery_rev = current_discovery_rev;
            announced_idle = false;
            consecutive_failures = 0;
        }

        // Short timeout: absence of an update is normal and just means the
        // list still stands. Drain any queued updates so we act on the latest
        // snapshot after a long session. When mDNS just reported a change,
        // avoid blocking on ADB so a Wi-Fi tablet connects immediately.
        let tracker_wait = if discovery_changed {
            Duration::from_millis(1)
        } else {
            Duration::from_millis(150)
        };
        match tracker.latest_update(tracker_wait) {
            Ok(Some(update)) => {
                // Wi-Fi goes through the direct path; a wireless-debugging
                // entry for the same tablet would only be a second route.
                adb_devices = update
                    .into_iter()
                    .filter(|d| !transport::adb::is_wireless(&d.serial))
                    .collect();
                announced_idle = false;
                consecutive_failures = 0;
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!("device tracker lost: {e}; reconnecting");
                adb_devices.clear();
                sleep_with_shutdown(Duration::from_secs(2), &shutdown);
                match DeviceTracker::connect() {
                    Ok(t) => {
                        tracker = t;
                        tracing::info!("device tracker reconnected");
                    }
                    Err(e) => tracing::warn!("reconnect failed: {e}"),
                }
                continue;
            }
        }

        // Paired tablets currently visible on the network.
        let mut direct: std::collections::HashMap<String, session::Direct> = Default::default();
        if let (Some(discovery), Some(dir)) = (&discovery, &trust_dir) {
            if let Ok(store) = transport::trust::TrustStore::load(dir) {
                for found in discovery.snapshot() {
                    let Some(fp) = found.fingerprint.filter(|fp| store.contains(fp)) else {
                        continue;
                    };
                    direct.insert(
                        format!("wifi:{}", found.name),
                        session::Direct {
                            addr: found.addr,
                            fingerprint: fp,
                            name: found.name,
                        },
                    );
                }
            }
        }
        let mut devices = adb_devices.clone();
        devices.extend(direct.keys().map(|serial| tracker::Device {
            serial: serial.clone(),
            state: "device".to_string(),
        }));
        control.observe(&devices);

        let Some(device) = devices
            .iter()
            .find(|d| d.is_ready() && !control.is_stopped(&d.serial))
            .cloned()
        else {
            if !announced_idle {
                if devices.is_empty() {
                    tracing::info!("no device connected");
                } else {
                    for device in &devices {
                        if control.is_stopped(&device.serial) {
                            tracing::info!(
                                "device {} is stopped — reconnect it or run `moreland start`",
                                device.serial
                            );
                        } else {
                            tracing::info!(
                                "device {} is {} — waiting",
                                device.serial,
                                device.state
                            );
                        }
                    }
                }
                announced_idle = true;
            }
            continue;
        };

        if !control.begin(&device.serial) {
            continue;
        }
        // `begin` cleared the session flag; a signal that landed just before
        // it must still end this session.
        if shutdown.load(Ordering::Relaxed) {
            session_stop.store(true, Ordering::Relaxed);
        }
        tracing::info!("device {} connected", device.serial);
        let target = match direct.remove(&device.serial) {
            Some(d) => session::Target::Direct(d),
            None => session::Target::Adb(device.serial.clone()),
        };
        let outcome = session::run(&target, &args.config, &session_stop);
        let stopped_by_command = control.end();

        if args.once || shutdown.load(Ordering::Relaxed) {
            match outcome {
                Ok(()) => tracing::info!("session ended cleanly"),
                Err(e) => tracing::warn!("session ended: {e:#}"),
            }
            break;
        }

        // Whatever the stop interrupted, it is not a failure to back off from.
        if stopped_by_command {
            if let Err(e) = outcome {
                tracing::debug!("session ended while stopping: {e:#}");
            }
            tracing::info!("session stopped by command");
            consecutive_failures = 0;
            announced_idle = false;
            continue;
        }

        match outcome {
            Ok(()) => {
                tracing::info!("session ended cleanly");
                consecutive_failures = 0;
            }
            Err(e) => {
                consecutive_failures += 1;
                tracing::warn!("session ended: {e:#}");
            }
        }

        // Back off when sessions keep failing immediately — an unplugged
        // cable, an uninstalled app, a tablet that never wakes — instead of
        // spinning on `am start` and hyprctl. A fresh mDNS resolution wakes
        // this wait immediately so reopening the tablet app connects at once.
        let backoff = Duration::from_secs(2 * u64::from(consecutive_failures.min(8)).max(1));
        if consecutive_failures > 2 {
            tracing::info!("retrying in {}s", backoff.as_secs());
        }
        sleep_until(backoff, || {
            shutdown.load(Ordering::Relaxed)
                || discovery
                    .as_ref()
                    .is_some_and(|d| d.revision() != seen_discovery_rev)
        });
    }

    tracing::info!("shutting down");
    Ok(())
}

fn sleep_with_shutdown(duration: Duration, shutdown: &AtomicBool) {
    sleep_until(duration, || shutdown.load(Ordering::Relaxed));
}

fn sleep_until(duration: Duration, mut wake: impl FnMut() -> bool) {
    let start = std::time::Instant::now();
    while start.elapsed() < duration {
        if wake() {
            break;
        }
        let remaining = duration.saturating_sub(start.elapsed());
        std::thread::sleep(remaining.min(Duration::from_millis(50)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Command, String> {
        parse_args(args.iter().map(|s| s.to_string()))
    }

    fn run(args: &[&str]) -> Args {
        match parse(args) {
            Ok(Command::Run(args)) => args,
            other => panic!("expected a run, got {other:?}"),
        }
    }

    #[test]
    fn defaults_leave_device_tuning_free() {
        let args = run(&[]);
        assert_eq!(args.config.fps, 90);
        assert!(!args.config.fps_explicit);
        assert!(args.config.resolution.is_none());
    }

    #[test]
    fn accepts_both_value_styles() {
        let args = run(&["--fps", "60", "--bitrate=8000", "--position-y=-1200"]);
        assert_eq!(args.config.fps, 60);
        assert!(args.config.fps_explicit);
        assert_eq!(args.config.bitrate_kbps, 8000);
        assert_eq!(args.config.position_y, -1200);
    }

    #[test]
    fn rejects_unknown_arguments_and_bad_values() {
        for bad in [
            &["--bitrat", "8000"][..],
            &["--fps", "abc"],
            &["--fps", "0"],
            &["--fps"],
            &["--target-usage", "9"],
            &["--width", "70000", "--height", "1200"],
            &["--width", "1921", "--height", "1200"],
            &["--width", "1920", "--height", "1081"],
            &["--width", "1920"],
            &["--once=yes"],
            &["--output-name", "a,b"],
            &["--transform", "8"],
            &["--transform", "-1"],
            &["--print-rule=yes"],
            &["--seconds", "0"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?} was accepted");
        }
    }

    #[test]
    fn transform_and_print_rule_are_parsed() {
        let args = run(&["--transform", "1"]);
        assert_eq!(args.config.transform, 1);
        assert!(matches!(
            parse(&["--transform", "3", "--print-rule"]),
            Ok(Command::PrintRule(c)) if c.transform == 3
        ));
    }

    #[test]
    fn shell_join_quotes_what_a_shell_would_split() {
        let list = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            shell_join(&list(&["--fps", "120", "--output-name", "HEADLESS-1"])),
            "--fps 120 --output-name HEADLESS-1"
        );
        assert_eq!(
            shell_join(&list(&["--output-name", "my output", ""])),
            "--output-name 'my output' ''"
        );
        assert_eq!(shell_join(&list(&["it's"])), "'it'\\''s'");
    }

    #[test]
    fn seconds_implies_once_and_stats() {
        let args = run(&["--seconds", "15"]);
        assert_eq!(args.seconds, Some(15));
        assert!(args.once && args.config.stats);
    }

    #[test]
    fn control_words_are_commands_only_on_their_own() {
        assert!(matches!(
            parse(&["stop"]),
            Ok(Command::Control(control::Request::Stop))
        ));
        assert!(matches!(
            parse(&["status"]),
            Ok(Command::Control(control::Request::Status))
        ));
        assert!(parse(&["stop", "--fps", "60"]).is_err());
        assert!(parse(&["--fps", "60", "start"]).is_err());
    }

    #[test]
    fn help_is_recognised() {
        assert!(matches!(parse(&["-h"]), Ok(Command::Help)));
    }

    #[test]
    fn sleep_with_shutdown_terminates_early_when_signaled() {
        let shutdown = AtomicBool::new(false);
        let start = std::time::Instant::now();
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(20));
                shutdown.store(true, Ordering::Relaxed);
            });
            sleep_with_shutdown(Duration::from_secs(5), &shutdown);
        });
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn sleep_until_wakes_early_on_discovery_change() {
        let rev = std::sync::atomic::AtomicU64::new(0);
        let start = std::time::Instant::now();
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(20));
                rev.fetch_add(1, Ordering::Relaxed);
            });
            sleep_until(Duration::from_secs(5), || rev.load(Ordering::Relaxed) != 0);
        });
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}
