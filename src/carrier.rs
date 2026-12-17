//! A WebSocket client carrier, just enough of RFC 6455 to move WTP frames.
//!
//! It speaks one subprotocol (`wayfarer-transport`), sends only binary messages,
//! and masks every frame because that is what a client must do.
//!
//! The relay is untrusted, so the transport bounds what it will carry instead of
//! trusting a length the relay declared: one message, in either direction, is at
//! most [`MAX_MESSAGE`]. This is our number, not a dependency's default — the
//! upgrade, the framing and the length rule are all written here.

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use sha1::{Digest, Sha1};

use crate::deadline::{stalled, timed_out};

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const SUBPROTOCOL: &str = "wayfarer-transport";

const OP_CONT: u8 = 0x0;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

/// Most bytes of upgrade reply this client will accept. Anything valid is a few
/// hundred bytes; the cap is here because the peer on the other end may never
/// send the blank line that ends the head.
const MAX_UPGRADE_HEAD: usize = 8 * 1024;

/// The WTP frame payload the session allows by default: `wtp::Config::max_frame`
/// is 64 KiB, and a message is sized in whole frames of that.
const WTP_MAX_FRAME: usize = 64 * 1024;

/// Frames one message may coalesce. The reference relay's carrier accepts
/// `max_frame * 32` per message for exactly this reason.
const COALESCED_FRAMES: usize = 32;

/// The largest WebSocket message this carrier will send or accept, in bytes.
///
/// A WTP frame is at most [`WTP_MAX_FRAME`] (64 KiB, `wtp::Config::max_frame`),
/// and one binary message may carry several complete frames back to back, so a
/// message is not a frame and cannot be bounded by the frame limit. This is the
/// one number both directions of this carrier use: [`Carrier::send`] refuses a
/// message above it, and [`Carrier::recv`] refuses a declared length above it
/// *before* reading the payload, so a hostile relay's number never becomes an
/// allocation. The reference relay states the same bound on its accept side
/// (`relay/src/relay.mjs`: `maxPayload: maxFrame * 32`).
///
/// The WTP codec still enforces the negotiated `max_frame` on every frame it
/// parses; that check is about protocol conformance, and it runs after the bytes
/// are here. This ceiling is the transport's own bound on how many bytes may be
/// here at all.
pub const MAX_MESSAGE: usize = WTP_MAX_FRAME * COALESCED_FRAMES;

pub struct Carrier {
    tcp: TcpStream,
    buf: Vec<u8>,
}

impl Carrier {
    /// Opens a WebSocket to `addr` (`host:port`) and completes the upgrade,
    /// waiting no longer than `limit` to reach the relay or for any one read of
    /// the upgrade reply.
    pub fn connect(addr: &str, limit: Duration) -> io::Result<Self> {
        if limit.is_zero() {
            return Err(timed_out("no time left to reach the relay"));
        }
        let tcp = Self::dial(addr, limit)?;
        let mut me = Self {
            tcp,
            buf: Vec::new(),
        };
        me.handshake(addr)
            .map_err(|e| stalled(e, "the relay", limit))?;
        Ok(me)
    }

    fn dial(addr: &str, limit: Duration) -> io::Result<TcpStream> {
        let addrs = addr
            .to_socket_addrs()
            .map_err(|e| io::Error::new(e.kind(), format!("bad relay address {addr}: {e}")))?;
        let mut refused = None;
        for candidate in addrs {
            match TcpStream::connect_timeout(&candidate, limit) {
                Ok(tcp) => {
                    tcp.set_nodelay(true)?;
                    tcp.set_read_timeout(Some(limit))?;
                    tcp.set_write_timeout(Some(limit))?;
                    return Ok(tcp);
                }
                Err(e) => refused = Some(e),
            }
        }
        Err(match refused {
            Some(e) => stalled(e, "the relay", limit),
            None => io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("bad relay address {addr}: it resolves to nothing"),
            ),
        })
    }

    /// Sets how long a read or write may block: the deadline that turns a relay
    /// which stopped forwarding into an error rather than a hang.
    pub fn set_timeout(&mut self, limit: Duration) -> io::Result<()> {
        if limit.is_zero() {
            return Err(timed_out("no time left to wait for the relay"));
        }
        self.tcp.set_read_timeout(Some(limit))?;
        self.tcp.set_write_timeout(Some(limit))
    }

    fn handshake(&mut self, addr: &str) -> io::Result<()> {
        let mut key = [0u8; 16];
        getrandom::getrandom(&mut key).map_err(|_| rng_error())?;
        let key = BASE64.encode(key);

        let request = format!(
            "GET / HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Protocol: {SUBPROTOCOL}\r\n\r\n"
        );
        self.tcp.write_all(request.as_bytes())?;
        self.tcp.flush()?;

        let head = self.read_until_headers_end()?;
        let text = String::from_utf8_lossy(&head);
        let mut lines = text.split("\r\n");
        let status = lines.next().unwrap_or_default();
        if !status.contains(" 101") {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("relay refused the upgrade: {status}"),
            ));
        }

        let mut accept = None;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            if name.eq_ignore_ascii_case("sec-websocket-accept") {
                accept = Some(value.trim().to_string());
            }
        }
        let expected = BASE64.encode(Sha1::digest(format!("{key}{GUID}").as_bytes()));
        if accept.as_deref() != Some(expected.as_str()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad Sec-WebSocket-Accept",
            ));
        }
        Ok(())
    }

    fn read_until_headers_end(&mut self) -> io::Result<Vec<u8>> {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            if self.tcp.read(&mut byte)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "relay closed during upgrade",
                ));
            }
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                return Ok(head);
            }
            if head.len() >= MAX_UPGRADE_HEAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("relay upgrade reply is larger than {MAX_UPGRADE_HEAD} bytes"),
                ));
            }
        }
    }

    /// Sends one binary message, refusing one above [`MAX_MESSAGE`] — the same
    /// ceiling [`Carrier::recv`] holds the relay to.
    pub fn send(&mut self, payload: &[u8]) -> io::Result<()> {
        if payload.len() > MAX_MESSAGE {
            return Err(above_ceiling(payload.len() as u64));
        }
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x80 | OP_BINARY);
        let mut mask = [0u8; 4];
        getrandom::getrandom(&mut mask).map_err(|_| rng_error())?;

        match payload.len() {
            n if n < 126 => frame.push(0x80 | n as u8),
            n if n <= u16::MAX as usize => {
                frame.push(0x80 | 126);
                frame.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                frame.push(0x80 | 127);
                frame.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        frame.extend_from_slice(&mask);
        frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));

        self.tcp.write_all(&frame)?;
        self.tcp.flush()
    }

    /// Waits for the next binary message. `Ok(None)` means the relay closed.
    ///
    /// A message is bounded by [`MAX_MESSAGE`] however it is split: a declared
    /// frame is refused by [`Carrier::read_frame`] before its payload is read,
    /// and fragmentation cannot walk past the ceiling because the pieces are
    /// counted together before they are appended.
    pub fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut message = Vec::new();
        loop {
            match self.read_frame()? {
                Some((OP_BINARY, payload, fin)) => {
                    Self::append(&mut message, &payload)?;
                    if fin {
                        return Ok(Some(message));
                    }
                }
                Some((OP_CONT, payload, fin)) => {
                    Self::append(&mut message, &payload)?;
                    if fin {
                        return Ok(Some(message));
                    }
                }
                Some((OP_PING, payload, _)) => {
                    self.send_control(OP_PONG, &payload)?;
                }
                Some((OP_PONG, _, _)) => {}
                Some((OP_CLOSE, _, _)) => return Ok(None),
                Some((_, _, _)) => {}
                None => return Ok(None),
            }
        }
    }

    /// Appends one piece of a fragmented message, refusing the piece that would
    /// take the message past [`MAX_MESSAGE`].
    fn append(message: &mut Vec<u8>, piece: &[u8]) -> io::Result<()> {
        let total = message.len() as u64 + piece.len() as u64;
        if total > MAX_MESSAGE as u64 {
            return Err(above_ceiling(total));
        }
        message.extend_from_slice(piece);
        Ok(())
    }

    fn send_control(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let mut frame = vec![0x80 | opcode];
        frame.push(0x80 | payload.len() as u8);
        let mut mask = [0u8; 4];
        getrandom::getrandom(&mut mask).map_err(|_| rng_error())?;
        frame.extend_from_slice(&mask);
        frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        self.tcp.write_all(&frame)
    }

    fn read_frame(&mut self) -> io::Result<Option<(u8, Vec<u8>, bool)>> {
        let head = match self.take(2)? {
            Some(b) => b,
            None => return Ok(None),
        };
        let opcode = head[0] & 0x0f;
        let fin = head[0] & 0x80 != 0;
        let masked = head[1] & 0x80 != 0;
        let len7 = (head[1] & 0x7f) as usize;

        let len = match len7 {
            126 => {
                let b = self.take(2)?.ok_or_else(eof)?;
                u16::from_be_bytes([b[0], b[1]]) as usize
            }
            127 => {
                let b = self.take(8)?.ok_or_else(eof)?;
                let mut raw = [0u8; 8];
                raw.copy_from_slice(&b);
                let declared = u64::from_be_bytes(raw);
                // The relay's own number, refused before a byte of payload is
                // read: this is the whole difference between a bound and a
                // buffer that grows until a deadline ends it.
                if declared > MAX_MESSAGE as u64 {
                    return Err(above_ceiling(declared));
                }
                declared as usize
            }
            n => n,
        };

        let mask = if masked {
            Some(self.take(4)?.ok_or_else(eof)?)
        } else {
            None
        };
        let mut payload = self.take(len)?.ok_or_else(eof)?;
        if let Some(mask) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
        Ok(Some((opcode, payload, fin)))
    }

    /// Returns exactly `n` bytes, or `None` if the socket closed first.
    fn take(&mut self, n: usize) -> io::Result<Option<Vec<u8>>> {
        while self.buf.len() < n {
            let mut chunk = [0u8; 16 * 1024];
            match self.tcp.read(&mut chunk) {
                Ok(0) => return Ok(None),
                Ok(count) => self.buf.extend_from_slice(&chunk[..count]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        let head: Vec<u8> = self.buf.drain(..n).collect();
        Ok(Some(head))
    }
}

fn rng_error() -> io::Error {
    io::Error::other("no randomness available")
}

/// A message the relay's own header asked for that this carrier will not carry.
/// `InvalidData` and a carrier-level message: the relay's transport claim was
/// refused, which is not a WTP stream fault and must be blamed as one or the
/// other and not both.
fn above_ceiling(bytes: u64) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "a {bytes}-byte WebSocket message is above this carrier's {MAX_MESSAGE}-byte ceiling"
        ),
    )
}

fn eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "relay closed mid-frame")
}
