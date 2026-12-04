// SPDX-License-Identifier: Apache-2.0

//! A streaming session to a paired tablet over Wi-Fi, without adb.
//!
//! Two TLS connections, each used in one direction only so neither needs a
//! lock: *control* (device → host: info, acks, touches) opened first, then
//! *video* (host → device). rustls cannot be read and written from two
//! threads on one connection, which is why they are separate.

use crate::tls::{self, Fingerprint, Identity, Peer};
use crate::Sender;
use anyhow::{bail, Context, Result};
use protocol::{DeviceInfo, DeviceMessage, Role};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const INFO_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound on the initial `DeviceInfo` message so a malformed peer cannot
/// grow `pending` without limit.
const MAX_INFO_BYTES: usize = 1024;

/// An open control connection and the first thing the tablet said on it.
pub struct Control {
    stream: tls::TlsStream,
    pub info: DeviceInfo,
}

pub fn open_control(addr: SocketAddr, identity: &Identity, device: Fingerprint) -> Result<Control> {
    let mut stream = tls::connect(addr, identity, Peer::Pinned(device), CONNECT_TIMEOUT)?.stream;
    stream
        .write_all(&[Role::Control.to_byte()])
        .context("opening the control connection")?;
    stream.flush()?;
    stream.sock.set_read_timeout(Some(INFO_TIMEOUT))?;

    // One byte at a time, so nothing past the info message is consumed here:
    // the ack reader must see it.
    let mut pending = Vec::new();
    let info = loop {
        let mut byte = [0u8; 1];
        match stream.read_exact(&mut byte) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).context("waiting for the tablet's device info"),
        }
        pending.push(byte[0]);
        if pending.len() > MAX_INFO_BYTES {
            bail!("device info message exceeded {MAX_INFO_BYTES} bytes");
        }
        match protocol::parse_device_message(&pending)? {
            Some((DeviceMessage::Info(info), _)) => break info,
            Some(_) => bail!("the tablet sent something other than its device info first"),
            None => {}
        }
    };
    stream
        .sock
        .set_read_timeout(Some(Duration::from_millis(500)))?;
    Ok(Control { stream, info })
}

/// Open the video connection and send the stream header. Acknowledgements and
/// touches are read from `control`.
pub fn open_video(
    addr: SocketAddr,
    identity: &Identity,
    device: Fingerprint,
    control: Control,
    header: &protocol::StreamHeader,
) -> Result<Sender> {
    let mut video = tls::connect(addr, identity, Peer::Pinned(device), CONNECT_TIMEOUT)?.stream;
    video
        .write_all(&[Role::Video.to_byte()])
        .context("opening the video connection")?;
    video.flush()?;
    video.sock.set_write_timeout(Some(Duration::from_secs(5)))?;
    Sender::over(FlushingWriter(video), Box::new(control.stream), header)
}

/// TLS buffers a record until it is flushed; frames must leave at once.
struct FlushingWriter(tls::TlsStream);

impl Write for FlushingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.0.write(buf)?;
        self.0.flush()?;
        Ok(n)
    }

    fn write_vectored(&mut self, bufs: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
        let n = self.0.write_vectored(bufs)?;
        self.0.flush()?;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}
