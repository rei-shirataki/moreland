// SPDX-License-Identifier: Apache-2.0

//! Wire format between the host daemon and the Android app.
//!
//! One stream header at connect, then a frame header + Annex-B payload per
//! access unit. The host may send a new stream header between frames when the
//! picture size changes; the device tells it apart from a frame header by the
//! magic, which as a `u32` exceeds [`MAX_FRAME_BYTES`]:
//!
//! ```text
//! StreamHeader (16 bytes)
//!   0..4   magic  "MRLD"
//!   4..6   version          u16
//!   6..8   width            u16
//!   8..10  height           u16
//!  10..12  framerate        u16
//!     12   codec            u8
//!  13..16  reserved
//!
//! FrameHeader (16 bytes), repeated
//!   0..4   payload length   u32
//!   4..12  pts, nanoseconds u64
//!     12   flags            u8   bit 0 = keyframe
//!  13..16  reserved
//!
//! ```
//!
//! Device → host messages are each introduced by a one-byte tag:
//!
//! ```text
//! ACK         (9 bytes)   tag 0x01, pts u64   a frame was rendered
//! TOUCH       (7 bytes)   tag 0x02, action u8, slot u8, x u16, y u16
//! TIMING      (25 bytes)  tag 0x03, see [`Timing`]
//! ORIENTATION (5 bytes)   tag 0x04, width u16, height u16
//!                         the device's current display size, e.g. after rotation
//! KEYFRAME    (1 byte)    tag 0x05
//!                         the decoder was rebuilt and needs a keyframe now
//! INFO        (6+N bytes) tag 0x06, width u16, height u16, len u8, board [u8; len]
//!                         first message on a direct (non-adb) control connection
//! ```
//!
//! Touch coordinates are normalised to `0..=TOUCH_EXTENT` across the whole
//! streamed image, so the host needs no knowledge of the tablet's panel size.
//!
//! Every multi-byte field is **big-endian**. That is deliberate: Kotlin's
//! `DataInputStream` reads big-endian natively, so the device side needs no
//! byte-swapping code at all.

use anyhow::{bail, Context, Result};

pub const MAGIC: [u8; 4] = *b"MRLD";
pub const VERSION: u16 = 5;
pub const STREAM_HEADER_LEN: usize = 16;
pub const FRAME_HEADER_LEN: usize = 16;

/// Host-side port for `adb forward` in the probes. The daemon lets adb pick a
/// free port per session instead.
pub const DEFAULT_PORT: u16 = 27183;
/// Abstract Unix socket the device app listens on when launched by hand.
///
/// The daemon never uses it: any app on the device can bind an abstract name
/// first, and a fixed one invites exactly that. Each session picks a fresh,
/// unguessable name instead and hands it to the app in [`SOCKET_EXTRA`].
pub const SOCKET_NAME: &str = "moreland";
/// Intent string extra naming the socket the app should listen on.
pub const SOCKET_EXTRA: &str = "com.moreland.display.SOCKET";
/// Boolean intent extra set when the device is reached over Wi-Fi (wireless
/// debugging), so the app can hold a low-latency Wi-Fi lock.
pub const WIRELESS_EXTRA: &str = "com.moreland.display.WIRELESS";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Codec {
    H264 = 0,
    H265 = 1,
}

impl Codec {
    pub fn from_u8(value: u8) -> Result<Self> {
        Ok(match value {
            0 => Codec::H264,
            1 => Codec::H265,
            other => bail!("unknown codec id {other}"),
        })
    }

    /// MIME type MediaCodec expects.
    pub fn mime(self) -> &'static str {
        match self {
            Codec::H264 => "video/avc",
            Codec::H265 => "video/hevc",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct StreamHeader {
    pub width: u16,
    pub height: u16,
    pub framerate: u16,
    pub codec: Codec,
}

impl StreamHeader {
    pub fn encode(&self) -> [u8; STREAM_HEADER_LEN] {
        let mut buf = [0u8; STREAM_HEADER_LEN];
        buf[0..4].copy_from_slice(&MAGIC);
        buf[4..6].copy_from_slice(&VERSION.to_be_bytes());
        buf[6..8].copy_from_slice(&self.width.to_be_bytes());
        buf[8..10].copy_from_slice(&self.height.to_be_bytes());
        buf[10..12].copy_from_slice(&self.framerate.to_be_bytes());
        buf[12] = self.codec as u8;
        buf
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < STREAM_HEADER_LEN {
            bail!("stream header too short: {} bytes", buf.len());
        }
        if buf[0..4] != MAGIC {
            bail!("bad magic: {:02x?}", &buf[0..4]);
        }
        let version = u16::from_be_bytes([buf[4], buf[5]]);
        if version != VERSION {
            bail!("unsupported protocol version {version} (expected {VERSION})");
        }
        Ok(Self {
            width: u16::from_be_bytes([buf[6], buf[7]]),
            height: u16::from_be_bytes([buf[8], buf[9]]),
            framerate: u16::from_be_bytes([buf[10], buf[11]]),
            codec: Codec::from_u8(buf[12])?,
        })
    }
}

pub const FLAG_KEYFRAME: u8 = 1 << 0;

/// Largest frame payload the device accepts; it drops the connection on
/// anything bigger rather than attempt the allocation. Mirrors
/// `Protocol.MAX_FRAME_BYTES` in the Android app, so the host can refuse to
/// send one instead of having the session die on the far side.
pub const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct FrameHeader {
    pub length: u32,
    pub pts_ns: u64,
    pub keyframe: bool,
}

impl FrameHeader {
    pub fn encode(&self) -> [u8; FRAME_HEADER_LEN] {
        let mut buf = [0u8; FRAME_HEADER_LEN];
        buf[0..4].copy_from_slice(&self.length.to_be_bytes());
        buf[4..12].copy_from_slice(&self.pts_ns.to_be_bytes());
        buf[12] = if self.keyframe { FLAG_KEYFRAME } else { 0 };
        buf
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < FRAME_HEADER_LEN {
            bail!("frame header too short: {} bytes", buf.len());
        }
        Ok(Self {
            length: u32::from_be_bytes(buf[0..4].try_into().unwrap()),
            pts_ns: u64::from_be_bytes(buf[4..12].try_into().unwrap()),
            keyframe: buf[12] & FLAG_KEYFRAME != 0,
        })
    }
}

/// Tag byte introducing each device → host message.
/// Device → host message types, matching upstream's tag registry:
/// 0x01 ACK, 0x02 TOUCH/POINTER, 0x03 TIMING, 0x04 ORIENTATION, 0x05 KEYFRAME,
/// 0x06 INFO (direct Wi-Fi control connection).
pub const TAG_ACK: u8 = 0x01;
pub const TAG_TOUCH: u8 = 0x02;
pub const TAG_TIMING: u8 = 0x03;
pub const TAG_ORIENTATION: u8 = 0x04;
pub const TAG_KEYFRAME: u8 = 0x05;
/// First message on a direct (non-adb) control connection: what the host
/// would otherwise have read with `getprop` and `wm size`.
pub const TAG_INFO: u8 = 0x06;

/// Device → host acknowledgement, sent when a frame is handed to the display.
///
/// This exists purely to make one-way latency measurable. Host and tablet have
/// unrelated monotonic clocks, so timestamps cannot be compared directly; a
/// round trip can be. The host measures send→ack and subtracts a baseline ping
/// RTT to isolate transport plus decode.
pub const ACK_LEN: usize = 1 + 8;

/// Length of an ORIENTATION message including its tag.
pub const ORIENTATION_LEN: usize = 1 + 2 + 2;

/// Length of a TOUCH message including its tag.
pub const TOUCH_LEN: usize = 1 + 1 + 1 + 2 + 2;

/// Length of a TIMING message including its tag.
pub const TIMING_LEN: usize = 1 + 24;

/// Where one frame spent its time on the tablet, in microseconds. All four
/// figures are differences between readings of the tablet's own clock, so they
/// mean something even though host and tablet clocks are unrelated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// Identifies the frame: the presentation timestamp it was sent with,
    /// truncated to microseconds the way the decoder reports it.
    pub pts_us: u64,
    /// From the whole frame arriving to the decoder accepting it. Non-zero
    /// when the decoder had no free input buffer.
    pub queue_wait_us: u32,
    /// From the decoder accepting the frame to the picture being ready.
    pub decode_us: u32,
    /// From the picture being ready to it actually reaching the screen, which
    /// the display only does on a refresh boundary.
    pub display_wait_us: u32,
    /// Time since the previous frame reached the screen; 0 for the first. The
    /// direct measure of stutter: an even stream has near-constant values.
    pub render_interval_us: u32,
}

impl Timing {
    pub fn encode(&self) -> [u8; TIMING_LEN] {
        let mut buf = [0u8; TIMING_LEN];
        buf[0] = TAG_TIMING;
        buf[1..9].copy_from_slice(&self.pts_us.to_be_bytes());
        buf[9..13].copy_from_slice(&self.queue_wait_us.to_be_bytes());
        buf[13..17].copy_from_slice(&self.decode_us.to_be_bytes());
        buf[17..21].copy_from_slice(&self.display_wait_us.to_be_bytes());
        buf[21..25].copy_from_slice(&self.render_interval_us.to_be_bytes());
        buf
    }

    fn decode(payload: &[u8]) -> Self {
        let u32_at = |at: usize| u32::from_be_bytes(payload[at..at + 4].try_into().unwrap());
        Self {
            pts_us: u64::from_be_bytes(payload[0..8].try_into().unwrap()),
            queue_wait_us: u32_at(8),
            decode_us: u32_at(12),
            display_wait_us: u32_at(16),
            render_interval_us: u32_at(20),
        }
    }
}

/// Wire encoding of a [`Timing`] message, for tests and tools.
pub fn encode_timing(timing: &Timing) -> [u8; TIMING_LEN] {
    timing.encode()
}

/// Touch coordinates run `0..=TOUCH_EXTENT` across the streamed image.
pub const TOUCH_EXTENT: u16 = u16::MAX;

/// Simultaneous contacts carried. Slots at or above this are refused.
pub const MAX_TOUCH_SLOTS: u8 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TouchAction {
    Down = 0,
    Move = 1,
    /// Finger lifted, or the gesture was cancelled; the host treats both alike.
    Up = 2,
}

impl TouchAction {
    pub fn from_u8(value: u8) -> Result<Self> {
        Ok(match value {
            0 => TouchAction::Down,
            1 => TouchAction::Move,
            2 => TouchAction::Up,
            other => bail!("unknown touch action {other}"),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchEvent {
    pub action: TouchAction,
    pub slot: u8,
    pub x: u16,
    pub y: u16,
}

impl TouchEvent {
    pub fn encode(&self) -> [u8; TOUCH_LEN] {
        let mut buf = [0u8; TOUCH_LEN];
        buf[0] = TAG_TOUCH;
        buf[1] = self.action as u8;
        buf[2] = self.slot;
        buf[3..5].copy_from_slice(&self.x.to_be_bytes());
        buf[5..7].copy_from_slice(&self.y.to_be_bytes());
        buf
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceMessage {
    Ack {
        pts_ns: u64,
    },
    /// The device's display changed size, usually because it was rotated.
    Orientation {
        width: u16,
        height: u16,
    },
    Touch(TouchEvent),
    /// Per-frame timing breakdown measured on the device.
    Timing(Timing),
    /// The device rebuilt its decoder and cannot show anything until the next
    /// keyframe, which would otherwise be up to a full keyframe interval away.
    KeyframeRequest,
    /// Sent once when a control connection opens.
    Info(DeviceInfo),
}

/// Facts about the tablet that the host needs before it can size the stream
/// or pick per-device tuning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    pub width: u16,
    pub height: u16,
    /// `Build.BOARD`, e.g. `hi6250`. Empty when unknown.
    pub board: String,
}

/// Longest board string accepted; real values are a dozen characters.
pub const MAX_BOARD_LEN: usize = 64;

pub fn encode_info(info: &DeviceInfo) -> Vec<u8> {
    let board = &info.board.as_bytes()[..info.board.len().min(MAX_BOARD_LEN)];
    let mut buf = Vec::with_capacity(6 + board.len());
    buf.push(TAG_INFO);
    buf.extend_from_slice(&info.width.to_be_bytes());
    buf.extend_from_slice(&info.height.to_be_bytes());
    buf.push(board.len() as u8);
    buf.extend_from_slice(board);
    buf
}

/// What a freshly accepted direct connection is for. Sent by the host as the
/// first byte after the TLS handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Host → device: stream header, then frames.
    Video,
    /// Device → host: info, acks, touches, orientation, keyframe requests.
    Control,
    /// First-time pairing exchange.
    Pairing,
}

impl Role {
    pub fn to_byte(self) -> u8 {
        match self {
            Role::Video => b'V',
            Role::Control => b'C',
            Role::Pairing => b'P',
        }
    }

    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            b'V' => Some(Role::Video),
            b'C' => Some(Role::Control),
            b'P' => Some(Role::Pairing),
            _ => None,
        }
    }
}

/// TCP port the tablet app listens on for direct connections.
pub const DIRECT_PORT: u16 = 27184;

/// mDNS service type the app advertises itself under.
pub const MDNS_SERVICE: &str = "_moreland._tcp.local.";

pub fn encode_orientation(width: u16, height: u16) -> [u8; ORIENTATION_LEN] {
    let mut buf = [0u8; ORIENTATION_LEN];
    buf[0] = TAG_ORIENTATION;
    buf[1..3].copy_from_slice(&width.to_be_bytes());
    buf[3..5].copy_from_slice(&height.to_be_bytes());
    buf
}

pub fn encode_ack(pts_ns: u64) -> [u8; ACK_LEN] {
    let mut buf = [0u8; ACK_LEN];
    buf[0] = TAG_ACK;
    buf[1..].copy_from_slice(&pts_ns.to_be_bytes());
    buf
}

/// Parse one device → host message from the front of `buf`.
///
/// Returns `Ok(None)` when `buf` holds only part of a message, so the caller
/// can read more and retry, and otherwise the message with the number of bytes
/// it occupied. An unknown tag is an error: the stream has no framing to
/// resynchronise on, so the connection cannot be trusted past it.
pub fn parse_device_message(buf: &[u8]) -> Result<Option<(DeviceMessage, usize)>> {
    let Some(&tag) = buf.first() else {
        return Ok(None);
    };
    match tag {
        TAG_ACK => {
            if buf.len() < ACK_LEN {
                return Ok(None);
            }
            let pts_ns = u64::from_be_bytes(buf[1..ACK_LEN].try_into().unwrap());
            Ok(Some((DeviceMessage::Ack { pts_ns }, ACK_LEN)))
        }
        TAG_TIMING => {
            if buf.len() < TIMING_LEN {
                return Ok(None);
            }
            Ok(Some((
                DeviceMessage::Timing(Timing::decode(&buf[1..TIMING_LEN])),
                TIMING_LEN,
            )))
        }
        TAG_ORIENTATION => {
            if buf.len() < ORIENTATION_LEN {
                return Ok(None);
            }
            let message = DeviceMessage::Orientation {
                width: u16::from_be_bytes([buf[1], buf[2]]),
                height: u16::from_be_bytes([buf[3], buf[4]]),
            };
            Ok(Some((message, ORIENTATION_LEN)))
        }
        TAG_KEYFRAME => Ok(Some((DeviceMessage::KeyframeRequest, 1))),
        TAG_INFO => {
            if buf.len() < 6 {
                return Ok(None);
            }
            let len = usize::from(buf[5]);
            if len > MAX_BOARD_LEN {
                bail!("device board string of {len} bytes is too long");
            }
            if buf.len() < 6 + len {
                return Ok(None);
            }
            let board = std::str::from_utf8(&buf[6..6 + len])
                .context("device board is not UTF-8")?
                .to_string();
            let info = DeviceInfo {
                width: u16::from_be_bytes([buf[1], buf[2]]),
                height: u16::from_be_bytes([buf[3], buf[4]]),
                board,
            };
            Ok(Some((DeviceMessage::Info(info), 6 + len)))
        }
        TAG_TOUCH => {
            if buf.len() < TOUCH_LEN {
                return Ok(None);
            }
            let event = TouchEvent {
                action: TouchAction::from_u8(buf[1])?,
                slot: buf[2],
                x: u16::from_be_bytes([buf[3], buf[4]]),
                y: u16::from_be_bytes([buf[5], buf[6]]),
            };
            if event.slot >= MAX_TOUCH_SLOTS {
                bail!("touch slot {} out of range", event.slot);
            }
            Ok(Some((DeviceMessage::Touch(event), TOUCH_LEN)))
        }
        other => bail!("unknown device message tag 0x{other:02x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn info_round_trips_and_waits_for_the_whole_message() {
        let info = DeviceInfo {
            width: 1920,
            height: 1200,
            board: "hi6250".into(),
        };
        let wire = encode_info(&info);
        for cut in 0..wire.len() {
            assert!(parse_device_message(&wire[..cut]).unwrap().is_none());
        }
        let (message, used) = parse_device_message(&wire).unwrap().unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(message, DeviceMessage::Info(info));
    }

    #[test]
    fn roles_round_trip_and_unknown_bytes_are_refused() {
        for role in [Role::Video, Role::Control, Role::Pairing] {
            assert_eq!(Role::from_byte(role.to_byte()), Some(role));
        }
        assert_eq!(Role::from_byte(b'X'), None);
    }

    #[test]
    fn stream_header_round_trips() {
        let header = StreamHeader {
            width: 1920,
            height: 1200,
            framerate: 60,
            codec: Codec::H264,
        };
        let decoded = StreamHeader::decode(&header.encode()).unwrap();
        assert_eq!(decoded.width, 1920);
        assert_eq!(decoded.height, 1200);
        assert_eq!(decoded.framerate, 60);
        assert_eq!(decoded.codec, Codec::H264);
    }

    #[test]
    fn frame_header_round_trips() {
        let header = FrameHeader {
            length: 32357,
            pts_ns: 1_666_666_600,
            keyframe: true,
        };
        let decoded = FrameHeader::decode(&header.encode()).unwrap();
        assert_eq!(decoded.length, 32357);
        assert_eq!(decoded.pts_ns, 1_666_666_600);
        assert!(decoded.keyframe);
    }

    #[test]
    fn rejects_bad_magic() {
        let mut buf = StreamHeader {
            width: 1,
            height: 1,
            framerate: 60,
            codec: Codec::H264,
        }
        .encode();
        buf[0] = b'X';
        assert!(StreamHeader::decode(&buf).is_err());
    }

    #[test]
    fn ack_round_trips() {
        let buf = encode_ack(1_666_666_600);
        assert_eq!(
            parse_device_message(&buf).unwrap(),
            Some((
                DeviceMessage::Ack {
                    pts_ns: 1_666_666_600
                },
                ACK_LEN
            ))
        );
    }

    #[test]
    fn timing_round_trips_and_waits_for_the_whole_message() {
        let timing = Timing {
            pts_us: 123_456_789,
            queue_wait_us: 1,
            decode_us: 7_800,
            display_wait_us: 9_100,
            render_interval_us: 16_667,
        };
        let wire = encode_timing(&timing);
        for cut in 0..wire.len() {
            assert!(parse_device_message(&wire[..cut]).unwrap().is_none());
        }
        assert_eq!(
            parse_device_message(&wire).unwrap(),
            Some((DeviceMessage::Timing(timing), TIMING_LEN))
        );
    }

    #[test]
    fn keyframe_request_is_a_single_byte() {
        assert_eq!(
            parse_device_message(&[TAG_KEYFRAME, TAG_ACK]).unwrap(),
            Some((DeviceMessage::KeyframeRequest, 1))
        );
    }

    #[test]
    fn touch_round_trips() {
        let event = TouchEvent {
            action: TouchAction::Move,
            slot: 3,
            x: 12345,
            y: 65535,
        };
        assert_eq!(
            parse_device_message(&event.encode()).unwrap(),
            Some((DeviceMessage::Touch(event), TOUCH_LEN))
        );
    }

    #[test]
    fn partial_messages_ask_for_more() {
        let buf = encode_ack(7);
        for cut in 0..ACK_LEN {
            assert_eq!(parse_device_message(&buf[..cut]).unwrap(), None);
        }
    }

    #[test]
    fn rejects_unknown_tags_actions_and_slots() {
        assert!(parse_device_message(&[0xff]).is_err());
        let mut touch = TouchEvent {
            action: TouchAction::Down,
            slot: 0,
            x: 0,
            y: 0,
        }
        .encode();
        touch[1] = 9;
        assert!(parse_device_message(&touch).is_err());
        touch[1] = 0;
        touch[2] = MAX_TOUCH_SLOTS;
        assert!(parse_device_message(&touch).is_err());
    }

    #[test]
    fn messages_decode_incrementally_across_kinds() {
        let touch = TouchEvent {
            action: TouchAction::Down,
            slot: 1,
            x: 10,
            y: 20,
        };
        let mut wire = Vec::new();
        wire.extend_from_slice(&encode_ack(42));
        wire.extend_from_slice(&encode_orientation(1200, 1920));
        wire.extend_from_slice(&touch.encode());
        wire.extend_from_slice(&encode_ack(43));

        let mut rest = &wire[..];
        let mut got = Vec::new();
        while let Some((message, used)) = parse_device_message(rest).unwrap() {
            got.push(message);
            rest = &rest[used..];
        }
        assert_eq!(
            got,
            [
                DeviceMessage::Ack { pts_ns: 42 },
                DeviceMessage::Orientation {
                    width: 1200,
                    height: 1920
                },
                DeviceMessage::Touch(touch),
                DeviceMessage::Ack { pts_ns: 43 },
            ]
        );
        assert!(rest.is_empty());
    }

    #[test]
    fn stream_header_magic_is_not_a_plausible_frame_length() {
        let magic = u32::from_be_bytes(MAGIC);
        assert!(magic as usize > MAX_FRAME_BYTES);
    }
}
