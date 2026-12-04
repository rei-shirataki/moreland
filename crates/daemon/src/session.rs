// SPDX-License-Identifier: Apache-2.0

//! One streaming session: virtual output -> capture -> encode -> USB -> tablet.

use anyhow::{bail, Context, Result};
use capture::session::{BufferMode, Capture, CaptureConfig};
use encoder::{Encoder, EncoderConfig};
use std::io::Read;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use transport::tls::{Fingerprint, Identity};
use transport::{adb, direct, stream_header, Sender};

use crate::inflight::InFlight;
use crate::output::VirtualOutput;
use crate::touch::{self, TouchInjector};

const APP_PACKAGE: &str = "com.moreland.display";
const APP_ACTIVITY: &str = "com.moreland.display/.DisplayActivity";

/// Frames allowed in flight (sent, not yet rendered and acknowledged).
///
/// Without a bound the host sends as fast as the compositor produces, and a
/// decoder slower than that — the Kirin 659's MSVDX is — builds a standing
/// queue in the socket and adb forward: a full-screen animation measured a
/// 285 ms median round trip against 11 ms at best. Capping the pipeline and
/// dropping the surplus *before* encoding keeps latency at roughly this many
/// frame times instead, at the cost of showing fewer frames.
const DEFAULT_MAX_IN_FLIGHT: usize = 3;

/// With no acknowledgement for this long, assume the device is not rendering
/// (surface detached, app backgrounded) and stop gating on it. Frames are
/// acked only when rendered, so without this the window would never reopen.
const ACK_STALL: Duration = Duration::from_millis(250);

/// A tablet reached over Wi-Fi without adb.
#[derive(Debug, Clone)]
pub struct Direct {
    pub addr: SocketAddr,
    pub fingerprint: Fingerprint,
    pub name: String,
}

/// How to reach the tablet for a session.
#[derive(Debug, Clone)]
pub enum Target {
    /// USB, through `adb forward`.
    Adb(String),
    /// Paired tablet over TLS.
    Direct(Direct),
}

impl Target {
    pub fn label(&self) -> &str {
        match self {
            Target::Adb(serial) => serial,
            Target::Direct(d) => &d.name,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    /// Explicit resolution. `None` matches the device's own panel aspect ratio.
    pub resolution: Option<(u32, u32)>,
    /// Cap on the auto-detected width, to keep encoder load sane.
    pub max_width: u32,
    pub fps: u32,
    pub bitrate_kbps: u32,
    /// Unacknowledged frames allowed in flight; see `DEFAULT_MAX_IN_FLIGHT`.
    pub max_in_flight: usize,
    /// CABAC entropy coding. CAVLC is cheaper for a weak decoder to parse.
    pub cabac: bool,
    /// Encoder speed/quality balance, 1 (quality) .. 7 (speed).
    pub target_usage: u32,
    /// Set when the user passed `--fps` / `--bitrate`; device tuning never
    /// overrides an explicit choice.
    pub fps_explicit: bool,
    pub bitrate_explicit: bool,
    pub max_in_flight_explicit: bool,
    pub position_x: i32,
    pub position_y: i32,
    /// Display scaling factor of the virtual output (UI size multiplier).
    pub scale: f64,
    pub output_name: String,
    /// Composite the mouse cursor into the streamed frames.
    pub paint_cursor: bool,
    /// Replay the tablet's touches on the host through uinput.
    pub touch: bool,
    /// Emit round-trip latency statistics on exit.
    pub stats: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            resolution: None,
            max_width: 1920,
            // Measured on Renoir + Pad 6 at 1920x1200, once capture and encode
            // were on the same GPU: median round trip 33.5 ms at 60, 25.5 ms at
            // 90, 18.8 ms at 120. Higher rates *lower* latency (a shorter frame
            // interval means less waiting for the next slot) and cost fewer
            // bytes, since smaller inter-frame deltas compress better. 144
            // saturates: 163 of 1764 frames unacked and a 208 ms stall.
            fps: 90,
            bitrate_kbps: 20_000,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            cabac: true,
            target_usage: 3,
            fps_explicit: false,
            bitrate_explicit: false,
            max_in_flight_explicit: false,
            // Right of a primary at 0x0, starting at x = 1920. This assumes
            // the primary is no wider than 1920px — on a wider display the
            // virtual output would overlap it rather than sit beside it.
            // Override with `--position`/`--position-y` if that does not hold
            // for your layout.
            position_x: 1920,
            position_y: 0,
            scale: 1.25,
            output_name: capture::VIRTUAL_OUTPUT_NAME.to_string(),
            paint_cursor: false,
            touch: true,
            stats: false,
        }
    }
}

impl Config {
    /// Apply per-device defaults for hardware known to need them.
    ///
    /// The 90 fps default was measured on a Qualcomm tablet. HiSilicon
    /// Kirin 659 (`hi6250`) decodes through an IMG MSVDX block that rejects
    /// `KEY_LOW_LATENCY` and is built for 1080p-class streams, so 1920x1200 at
    /// 90 fps backs up its input queue and latency climbs instead of falling.
    fn tuned_for(&self, platform: &str) -> Config {
        let mut tuned = self.clone();
        if platform.trim() == "hi6250" {
            if !tuned.fps_explicit {
                tuned.fps = 60;
            }
            if !tuned.bitrate_explicit {
                tuned.bitrate_kbps = 12_000;
            }
            // Measured with a full-screen animation: the MSVDX decoder tops
            // out near 60 fps whatever the offered rate (90 fps delivered the
            // same ~1135 frames and only added latency), so latency tracks
            // the in-flight depth. 2 keeps every frame the decoder can take at
            // an 18 ms median; 3 gives 34 ms, 1 halves the delivered frames.
            // Bitrate, CAVLC and target-usage made no measurable difference.
            if !tuned.max_in_flight_explicit {
                tuned.max_in_flight = 2;
            }
            tracing::info!(
                "device profile hi6250 (Kirin 659): {} fps, {} kbps, {} in flight",
                tuned.fps,
                tuned.bitrate_kbps,
                tuned.max_in_flight
            );
        }
        tuned
    }
}

/// `moreland-` and 128 random bits in hex: unguessable, and safe to pass
/// through `adb shell` unquoted.
fn session_socket_name() -> Result<String> {
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .context("reading /dev/urandom for the session socket name")?;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("moreland-{hex}"))
}

pub fn app_installed(serial: &str) -> Result<bool> {
    let out = adb::shell(serial, &format!("pm list packages {APP_PACKAGE}"))?;
    Ok(out.contains(APP_PACKAGE))
}

/// Stream until `shutdown` is set, the device vanishes, or the app disconnects.
///
/// Every resource here is RAII-scoped: the virtual output and the adb forward
/// are removed when this function returns, however it returns.
pub fn run(target: &Target, config: &Config, shutdown: &AtomicBool) -> Result<()> {
    let label = target.label();
    let serial = match target {
        Target::Adb(serial) => Some(serial.as_str()),
        Target::Direct(_) => None,
    };
    // A direct tablet is asked what adb would have been: its size and board.
    let identity = match target {
        Target::Direct(_) => Some(Identity::load_or_create(&Identity::default_dir()?)?),
        Target::Adb(_) => None,
    };
    let mut control = match (target, &identity) {
        (Target::Direct(d), Some(identity)) => Some(
            direct::open_control(d.addr, identity, d.fingerprint)
                .context("connecting to the tablet — is the Moreland app open on it?")?,
        ),
        _ => None,
    };
    let platform = match (serial, &control) {
        (Some(serial), _) => adb::shell(serial, "getprop ro.board.platform").unwrap_or_default(),
        (None, Some(control)) => control.info.board.clone(),
        (None, None) => String::new(),
    };
    let config = config.tuned_for(&platform);
    if let Some(serial) = serial {
        if !app_installed(serial)? {
            bail!(
                "app not installed on the tablet.\n\
                 Build it with `cd android && ANDROID_HOME=/opt/android-sdk ./gradlew assembleRelease`,\n\
                 then `adb install -r android/app/build/outputs/apk/release/app-release.apk`."
            );
        }
    }

    // Match the tablet's own aspect ratio unless told otherwise, so the image
    // fills its screen instead of letterboxing. The orientation is read now,
    // not left for the device's report: building the output landscape for a
    // portrait tablet costs a full pipeline rebuild a few seconds in.
    let current = match (serial, &control) {
        (Some(serial), _) => adb::current_display_size(serial),
        (None, Some(control)) => Some((
            u32::from(control.info.width),
            u32::from(control.info.height),
        )),
        (None, None) => None,
    };
    let portrait = current.is_some_and(|(w, h)| h > w);
    let (width, height) = match config.resolution {
        Some((w, h)) => {
            let (long, short) = (w.max(h), w.min(h));
            if portrait {
                (short, long)
            } else {
                (long, short)
            }
        }
        None => {
            let panel = match current {
                Some(size) => size,
                None => adb::display_size(serial.context("the tablet did not report its size")?)?,
            };
            let scaled = adb::stream_resolution(panel, config.max_width);
            tracing::info!(
                "device display {}x{} -> streaming {}x{}",
                panel.0,
                panel.1,
                scaled.0,
                scaled.1
            );
            scaled
        }
    };

    let output = VirtualOutput::create(
        &config.output_name,
        width,
        height,
        config.fps,
        config.position_x,
        config.position_y,
        config.scale,
    )?;
    if output.applied_mode() {
        tracing::info!(
            "virtual output {} at {}x{}@{}",
            output.name(),
            width,
            height,
            config.fps
        );
    } else {
        tracing::info!(
            "using existing output {} with its own mode; encoding at whatever \
             size it reports",
            output.name()
        );
    }

    // Everything from here to the probe below launches the app over adb. A
    // direct tablet is already running it: it answered the control connection.
    let forward = match serial {
        Some(serial) => {
            // A fresh name per session. Abstract socket names are first-come on
            // Android, so with a fixed one any app on the tablet could bind it
            // while ours is force-stopped below and receive the desktop stream.
            let socket = session_socket_name()?;
            // Port 0: adb picks a free one, so two devices or daemons never collide.
            let forward = adb::Forward::new(serial, 0, &format!("localabstract:{socket}"))?;

            // The abstract socket name is process-wide on Android, so a stale
            // instance from a previous run would keep it bound and answer with
            // a dead surface.
            let _ = adb::shell(serial, &format!("am force-stop {APP_PACKAGE}"));
            if !sleep_unless(Duration::from_millis(500), shutdown) {
                return Ok(());
            }

            // Wake the tablet first. A sleeping or locked device starts the
            // activity without ever making it visible, so no surface is created
            // and the session dies with "no valid surface available" — which
            // looks like a crash but is just a dark screen.
            let _ = adb::shell(serial, "input keyevent KEYCODE_WAKEUP");
            let _ = adb::shell(serial, "wm dismiss-keyguard");
            if !sleep_unless(Duration::from_millis(400), shutdown) {
                return Ok(());
            }

            adb::shell(
                serial,
                &format!(
                    "am start -n {APP_ACTIVITY} --es {} {socket} --ez {} {}",
                    protocol::SOCKET_EXTRA,
                    protocol::WIRELESS_EXTRA,
                    adb::is_wireless(serial),
                ),
            )
            .context("launching the display app")?;
            if !sleep_unless(Duration::from_millis(2500), shutdown) {
                return Ok(());
            }
            Some(forward)
        }
        None => None,
    };

    // Probe what this machine's encoder can actually import rather than
    // assuming; both the format and its modifiers are GPU-vendor specific.
    // XR24 first — the output is opaque, so alpha is wasted work — then AR24,
    // which is all Intel's iHD driver offers for 8-bit RGB (issue #3).
    let mut allowed: Vec<(u32, Vec<u64>)> = [capture::XR24, capture::AR24]
        .into_iter()
        .filter_map(|f| encoder::supported_modifiers(f).map(|m| (f, m)))
        .collect();
    // Formats the encoder cannot import as DMA-BUF stay usable as a last
    // resort: the encoder wraps a linear buffer as system memory instead
    // (see `Encoder::new`). Listed after everything zero-copy, so they are
    // only picked when the compositor offers nothing better.
    for f in [capture::XR24, capture::AR24] {
        if !allowed.iter().any(|(a, _)| *a == f) {
            allowed.push((f, vec![0]));
        }
    }
    tracing::debug!(
        "consumer accepts {:02x?}",
        allowed
            .iter()
            .map(|(f, m)| (capture::session::fourcc_name(*f), m))
            .collect::<Vec<_>>()
    );

    let build_pipeline = || -> Result<(Capture, Arc<Encoder>)> {
        let capture = Capture::new(
            output.name(),
            &CaptureConfig {
                mode: BufferMode::Dmabuf,
                pool_size: 3,
                allowed_formats: allowed.clone(),
                paint_cursor: config.paint_cursor,
            },
        )?;
        tracing::info!(
            "capture {}x{} format {} modifier 0x{:016x}",
            capture.width,
            capture.height,
            capture::session::fourcc_name(capture.format),
            capture.modifier.unwrap_or(0)
        );
        let encoder = Arc::new(Encoder::new(&EncoderConfig {
            width: capture.width,
            height: capture.height,
            framerate: config.fps,
            bitrate_kbps: config.bitrate_kbps,
            cabac: config.cabac,
            target_usage: config.target_usage,
            fourcc: capture.format,
            modifier: capture.modifier.unwrap_or(0),
            ..Default::default()
        })?);
        Ok((capture, encoder))
    };

    let (mut capture, mut encoder) = build_pipeline()?;
    let mut size = (capture.width, capture.height);

    let header = stream_header(capture.width, capture.height, config.fps)?;
    let mut sender = match (&forward, target, &identity, control.take()) {
        (Some(forward), _, _, _) => Sender::connect(forward.local_port()?, &header)
            .context("connecting to the app — is it in the foreground on the tablet?")?,
        (None, Target::Direct(d), Some(identity), Some(control)) => {
            direct::open_video(d.addr, identity, d.fingerprint, control, &header)
                .context("opening the video connection — is the app in the foreground?")?
        }
        _ => bail!("no way to reach the tablet"),
    };
    tracing::info!("streaming to {label}");

    // `alive` spans the whole session; `running` is per pipeline, so the
    // threads that belong to one encoder can stop while the ack reader (and
    // any half-read message in it) carries on across a resize.
    let alive = Arc::new(AtomicBool::new(true));
    let in_flight: Arc<Mutex<InFlight>> = Arc::new(Mutex::new(InFlight::default()));
    let round_trips: Arc<Mutex<RoundTrips>> = Arc::new(Mutex::new(RoundTrips::default()));
    let last_ack: Arc<Mutex<Instant>> = Arc::new(Mutex::new(Instant::now()));
    // The device's latest reported display size, until the loop acts on it.
    let reported: Arc<Mutex<Option<(u16, u16)>>> = Arc::new(Mutex::new(None));
    // Wakes the capture loop when `reported` changes on an idle screen.
    let resize_pending = Arc::new(AtomicBool::new(false));
    // Set by the device when it rebuilt its decoder; the capture loop turns it
    // into a forced keyframe on whichever encoder is current.
    let keyframe_wanted = Arc::new(AtomicBool::new(false));

    // Created after the output exists so the compositor can bind the device to
    // it. Touch is optional: without /dev/uinput access the display still works.
    let mut touch_in = if config.touch {
        match TouchInjector::create() {
            Ok(injector) => {
                // Hyprland discovers the device asynchronously; give it a
                // moment before naming it in a rule.
                std::thread::sleep(Duration::from_millis(300));
                if let Err(e) = output.bind_input_device(touch::DEVICE_NAME) {
                    tracing::warn!(
                        "touch is on, but could not be bound to {}: {e:#}\n\
                         map {} to that output in your compositor config",
                        output.name(),
                        touch::DEVICE_NAME
                    );
                }
                Some(injector)
            }
            Err(e) => {
                tracing::warn!("touch disabled: {e:#}");
                None
            }
        }
    } else {
        None
    };

    let ack_thread = {
        let last_ack = Arc::clone(&last_ack);
        let mut reader = sender.ack_reader()?;
        let in_flight = Arc::clone(&in_flight);
        let round_trips = Arc::clone(&round_trips);
        let alive = Arc::clone(&alive);
        let reported = Arc::clone(&reported);
        let resize_pending = Arc::clone(&resize_pending);
        let keyframe_wanted = Arc::clone(&keyframe_wanted);
        let record_stats = config.stats;
        std::thread::spawn(move || {
            // Messages are small and fixed-length per tag; one can arrive
            // split across reads, so keep what has not parsed yet.
            let mut pending: Vec<u8> = Vec::with_capacity(256);
            let mut chunk = [0u8; 256];
            'read: while alive.load(Ordering::Relaxed) {
                match reader.read(&mut chunk) {
                    Ok(0) => {
                        tracing::info!("device closed the transport connection");
                        alive.store(false, Ordering::Relaxed);
                        break;
                    }
                    Ok(n) => {
                        pending.extend_from_slice(&chunk[..n]);
                        let mut consumed = 0usize;
                        loop {
                            match protocol::parse_device_message(&pending[consumed..]) {
                                Ok(Some((message, used))) => {
                                    consumed += used;
                                    match message {
                                        protocol::DeviceMessage::Ack { pts_ns } => {
                                            let now = Instant::now();
                                            *last_ack.lock().unwrap() = now;
                                            if let Some(rtt) =
                                                in_flight.lock().unwrap().ack(pts_ns, now)
                                            {
                                                if record_stats {
                                                    round_trips.lock().unwrap().record(rtt);
                                                }
                                            }
                                        }
                                        protocol::DeviceMessage::Orientation { width, height } => {
                                            if (100..=10_000).contains(&width)
                                                && (100..=10_000).contains(&height)
                                            {
                                                *reported.lock().unwrap() = Some((width, height));
                                                resize_pending.store(true, Ordering::Relaxed);
                                            } else {
                                                tracing::warn!(
                                                    "ignoring invalid orientation dimensions: {width}x{height}"
                                                );
                                            }
                                        }
                                        // Only read once, before the session starts.
                                        protocol::DeviceMessage::Info(_) => {}
                                        protocol::DeviceMessage::KeyframeRequest => {
                                            keyframe_wanted.store(true, Ordering::Relaxed);
                                        }
                                        protocol::DeviceMessage::Touch(event) => {
                                            if let Some(injector) = touch_in.as_mut() {
                                                if let Err(e) = injector.inject(event) {
                                                    tracing::warn!("touch injection failed: {e:#}");
                                                    touch_in = None;
                                                }
                                            }
                                        }
                                    }
                                }
                                Ok(None) => break,
                                Err(e) => {
                                    // No framing to resynchronise on.
                                    tracing::warn!("device sent garbage, closing: {e:#}");
                                    alive.store(false, Ordering::Relaxed);
                                    break 'read;
                                }
                            }
                        }
                        pending.drain(..consumed);
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::TimedOut
                                | std::io::ErrorKind::Interrupted
                        ) => {}
                    Err(e) => {
                        tracing::warn!("transport read failed, closing: {e}");
                        alive.store(false, Ordering::Relaxed);
                        break;
                    }
                }
            }
        })
    };

    struct SessionGuard<'a> {
        serial: Option<&'a str>,
        alive: Arc<AtomicBool>,
        ack_thread: Option<std::thread::JoinHandle<()>>,
    }

    impl<'a> Drop for SessionGuard<'a> {
        fn drop(&mut self) {
            self.alive.store(false, Ordering::Relaxed);
            if let Some(handle) = self.ack_thread.take() {
                let _ = handle.join();
            }
            if let Some(serial) = self.serial {
                let _ = adb::shell(serial, &format!("am force-stop {APP_PACKAGE}"));
            }
        }
    }

    let _session_guard = SessionGuard {
        serial,
        alive: Arc::clone(&alive),
        ack_thread: Some(ack_thread),
    };

    // Set when the compositor would not switch to the size the device asked
    // for; without it the loop would rebuild the pipeline forever.
    let rejected: std::cell::Cell<Option<(u32, u32)>> = std::cell::Cell::new(None);

    // The size the picture should have for the device's reported display, or
    // `None` when it is already that size, or when the compositor cannot resize.
    let wanted_size = |size: (u32, u32)| -> Option<(u32, u32)> {
        compute_wanted_size(
            output.can_resize() && rejected.get().is_none(),
            *reported.lock().unwrap(),
            config.resolution,
            config.max_width,
            size,
        )
    };

    enum Exit {
        Stopped,
        Resize((u32, u32)),
    }

    let frame_duration_ns = 1_000_000_000u64 / u64::from(config.fps);
    let mut index = 0u64;
    let mut dropped = 0u64;
    let mut sender = Some(sender);
    let final_result: Result<()>;

    loop {
        let running = Arc::new(AtomicBool::new(true));

        // The drain thread owns the sender: an encoded packet goes out the
        // moment it exists. Sending from the capture loop instead held every
        // packet until the *next* capture returned, which on a static screen is
        // an arbitrarily long wait and on a busy one is up to a full frame of
        // added latency.
        let drain_thread = {
            let mut sender = sender.take().expect("sender is returned by every drain");
            let encoder = Arc::clone(&encoder);
            let running = Arc::clone(&running);
            let alive = Arc::clone(&alive);
            let in_flight = Arc::clone(&in_flight);
            std::thread::spawn(move || -> (Sender, Result<()>) {
                while running.load(Ordering::Relaxed) && alive.load(Ordering::Relaxed) {
                    match encoder.pull_packet(Duration::from_millis(100)) {
                        Ok(Some(p)) => {
                            in_flight.lock().unwrap().push(p.pts_ns, Instant::now());
                            if let Err(e) = sender.send_frame(&p.data, p.pts_ns, p.keyframe) {
                                running.store(false, Ordering::Relaxed);
                                return (sender, Err(e));
                            }
                        }
                        Ok(None) => continue,
                        Err(e) => {
                            tracing::error!("encoder: {e}");
                            running.store(false, Ordering::Relaxed);
                            return (sender, Err(e));
                        }
                    }
                }
                (sender, Ok(()))
            })
        };

        let exit = (|| -> Result<Exit> {
            while !shutdown.load(Ordering::Relaxed)
                && running.load(Ordering::Relaxed)
                && alive.load(Ordering::Relaxed)
            {
                if let Some(target) = wanted_size(size) {
                    resize_pending.store(false, Ordering::Relaxed);
                    return Ok(Exit::Resize(target));
                }
                let Some(timing) = capture.capture_frame_until(|| {
                    shutdown.load(Ordering::Relaxed)
                        || !running.load(Ordering::Relaxed)
                        || !alive.load(Ordering::Relaxed)
                        || resize_pending.load(Ordering::Relaxed)
                })?
                else {
                    if shutdown.load(Ordering::Relaxed)
                        || !running.load(Ordering::Relaxed)
                        || !alive.load(Ordering::Relaxed)
                    {
                        break;
                    }
                    resize_pending.store(false, Ordering::Relaxed);
                    if let Some(target) = wanted_size(size) {
                        return Ok(Exit::Resize(target));
                    }
                    continue;
                };
                let slot = index;
                index += 1;

                // Shed load before encoding: a dropped source frame costs
                // nothing, while one already queued toward a slow decoder is
                // latency.
                {
                    let mut in_flight = in_flight.lock().unwrap();
                    if in_flight.len() >= config.max_in_flight {
                        if last_ack.lock().unwrap().elapsed() < ACK_STALL {
                            dropped += 1;
                            continue;
                        }
                        // Nothing has been acknowledged for a while; forget the
                        // stale entries so a recovering device is not gated on
                        // frames that will never be acked.
                        in_flight.clear();
                    }
                }
                let dmabuf = capture
                    .dmabuf(timing.buffer_index)
                    .context("capture produced no DMA-BUF")?;
                if keyframe_wanted.swap(false, Ordering::Relaxed) {
                    tracing::info!("device rebuilt its decoder; forcing a keyframe");
                    encoder.request_keyframe();
                }
                encoder.push_frame(dmabuf, slot * frame_duration_ns)?;
            }
            Ok(Exit::Stopped)
        })();

        running.store(false, Ordering::Relaxed);
        let (returned, send_result) = match drain_thread.join() {
            Ok(done) => done,
            Err(_) => {
                final_result = Err(anyhow::anyhow!("send thread panicked"));
                break;
            }
        };
        sender = Some(returned);

        let target = match exit {
            Ok(Exit::Resize(target)) if send_result.is_ok() => target,
            other => {
                final_result = other.map(|_| ()).and(send_result);
                break;
            }
        };

        // The device was rotated. Tear the pipeline down before touching the
        // output so the capture session never sees the mode change, then
        // bring it back at the new size and tell the device.
        tracing::info!(
            "device display reported; resizing stream {}x{} -> {}x{}",
            size.0,
            size.1,
            target.0,
            target.1
        );
        drop(capture);
        drop(encoder);
        if let Err(e) = output.resize(target.0, target.1) {
            tracing::warn!("{e:#}; keeping the current size");
            rejected.set(Some(target));
        }
        let rebuilt = build_pipeline();
        match rebuilt {
            Ok((new_capture, new_encoder)) => {
                capture = new_capture;
                encoder = new_encoder;
            }
            Err(e) => {
                return Err(e.context("rebuilding the pipeline after a rotation"));
            }
        }
        size = (capture.width, capture.height);
        in_flight.lock().unwrap().clear();
        if let Err(e) = stream_header(capture.width, capture.height, config.fps)
            .and_then(|h| sender.as_mut().unwrap().send_header(&h))
        {
            final_result = Err(e);
            break;
        }
    }

    drop(_session_guard);

    if config.stats {
        report(
            &round_trips.lock().unwrap(),
            index,
            dropped,
            config.max_in_flight,
            sender.as_ref().map_or(0, Sender::bytes_sent),
        );
    }

    drop(forward);
    drop(output);
    final_result
}

/// Round-trip samples kept for `--stats`; about 28 minutes at 60 fps.
const ROUND_TRIP_WINDOW: usize = 100_000;

/// Round-trip times for `--stats`, bounded in memory. Once full, the oldest
/// sample is overwritten, so a long session reports on its most recent stretch
/// (where a late regression such as thermal throttling shows up) rather than
/// on its first half hour.
#[derive(Default)]
struct RoundTrips {
    samples: Vec<Duration>,
    total: u64,
}

impl RoundTrips {
    fn record(&mut self, rtt: Duration) {
        if self.samples.len() < ROUND_TRIP_WINDOW {
            self.samples.push(rtt);
        } else {
            self.samples[(self.total % ROUND_TRIP_WINDOW as u64) as usize] = rtt;
        }
        self.total += 1;
    }
}

fn report(trips: &RoundTrips, frames: u64, dropped: u64, max_in_flight: usize, bytes: u64) {
    println!("\n  frames captured   {frames}");
    println!("  frames dropped    {dropped}  (kept under {max_in_flight} in flight)");
    println!("  bytes sent        {:.1} MB", bytes as f64 / 1e6);
    println!("  acks received     {}", trips.total);
    if trips.samples.is_empty() {
        println!("\n  no acknowledgements — check `adb logcat -s Moreland`");
        return;
    }
    let total = trips.total;
    let mut trips = trips.samples.clone();
    trips.sort_unstable();
    let ms = |d: Duration| d.as_secs_f64() * 1000.0;
    let scope = if trips.len() as u64 == total {
        String::new()
    } else {
        format!(" (last {} acks)", trips.len())
    };
    println!("\n  round trip{scope}: host send -> device render -> host ack");
    println!("    min       {:>8.2} ms", ms(trips[0]));
    println!("    median    {:>8.2} ms", ms(trips[trips.len() / 2]));
    println!(
        "    p95       {:>8.2} ms",
        ms(trips[trips.len() * 95 / 100])
    );
    println!("    max       {:>8.2} ms", ms(trips[trips.len() - 1]));
}

/// Sleep up to `duration`, returning `false` early if `shutdown` is raised.
fn sleep_unless(duration: Duration, shutdown: &AtomicBool) -> bool {
    let start = Instant::now();
    while start.elapsed() < duration {
        if shutdown.load(Ordering::Relaxed) {
            return false;
        }
        let remaining = duration.saturating_sub(start.elapsed());
        std::thread::sleep(remaining.min(Duration::from_millis(100)));
    }
    !shutdown.load(Ordering::Relaxed)
}

fn compute_wanted_size(
    can_resize: bool,
    reported: Option<(u16, u16)>,
    config_resolution: Option<(u32, u32)>,
    max_width: u32,
    current_size: (u32, u32),
) -> Option<(u32, u32)> {
    if !can_resize {
        return None;
    }
    // The ack reader only stores dimensions in 100..=10_000.
    let (w, h) = reported?;
    let portrait = h > w;
    let target = match config_resolution {
        Some((ew, eh)) => {
            let (long, short) = (ew.max(eh), ew.min(eh));
            if portrait {
                (short, long)
            } else {
                (long, short)
            }
        }
        None => adb::stream_resolution((u32::from(w), u32::from(h)), max_width),
    };
    (target != current_size).then_some(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_socket_names_are_fresh_and_shell_safe() {
        let a = session_socket_name().unwrap();
        let b = session_socket_name().unwrap();
        assert_ne!(a, b);
        assert_eq!(a.len(), "moreland-".len() + 32);
        // Must also satisfy the app's own pattern, [A-Za-z0-9._-]{1,64}.
        assert!(a.len() <= 64);
        assert!(a
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)));
    }

    #[test]
    fn wanted_size_ignored_when_output_cannot_resize() {
        // labwc or borrowed output
        let res = compute_wanted_size(false, Some((1200, 1920)), None, 1920, (1920, 1200));
        assert_eq!(res, None);
    }

    #[test]
    fn wanted_size_detects_rotation_to_portrait() {
        let res = compute_wanted_size(true, Some((1200, 1920)), None, 1920, (1920, 1200));
        assert_eq!(res, Some((1200, 1920)));
    }

    #[test]
    fn round_trips_keep_the_most_recent_window() {
        let mut trips = RoundTrips::default();
        for ms in 0..(ROUND_TRIP_WINDOW as u64 + 10) {
            trips.record(Duration::from_millis(ms));
        }
        assert_eq!(trips.total, ROUND_TRIP_WINDOW as u64 + 10);
        assert_eq!(trips.samples.len(), ROUND_TRIP_WINDOW);
        // The ten oldest samples were overwritten by the ten newest.
        assert!(!trips.samples.contains(&Duration::from_millis(9)));
        assert!(trips
            .samples
            .contains(&Duration::from_millis(ROUND_TRIP_WINDOW as u64 + 9)));
    }

    #[test]
    fn wanted_size_noop_when_dimensions_match() {
        let res = compute_wanted_size(true, Some((1920, 1200)), None, 1920, (1920, 1200));
        assert_eq!(res, None);
    }

    #[test]
    fn sleep_unless_returns_early_on_shutdown() {
        let shutdown = AtomicBool::new(false);
        let start = Instant::now();
        let completed = std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(20));
                shutdown.store(true, Ordering::Relaxed);
            });
            sleep_unless(Duration::from_secs(5), &shutdown)
        });
        assert!(!completed);
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}
