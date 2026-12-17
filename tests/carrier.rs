//! The carrier's own bound: what it will carry in one WebSocket message, in
//! either direction, and what a declared length that is refused costs.
//!
//! These speak to a fake relay rather than the Node reference: the point here is
//! the transport's rule, and a relay that lies about a length in its own header
//! is not something the reference relay can be asked to do.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use sha1::{Digest, Sha1};
use wayfarer_http::carrier::{Carrier, MAX_MESSAGE};

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const OP_CONT: u8 = 0x0;
const OP_BINARY: u8 = 0x2;

/// Completes the upgrade on `tcp` the way a relay would.
fn upgrade(tcp: &mut TcpStream) {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while tcp.read(&mut byte).unwrap_or(0) == 1 {
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&head).to_string();
    let key = text
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("sec-websocket-key")
                .then(|| value.trim().to_string())
        })
        .expect("the upgrade carries a key");
    let accept = BASE64.encode(Sha1::digest(format!("{key}{GUID}").as_bytes()));
    let reply = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: wayfarer-transport\r\n\r\n"
    );
    tcp.write_all(reply.as_bytes()).unwrap();
    tcp.flush().unwrap();
}

/// Accepts one connection, upgrades it, and hands the socket to `serve`.
fn relay<F>(serve: F) -> (String, thread::JoinHandle<()>)
where
    F: FnOnce(TcpStream) + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let handle = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        upgrade(&mut tcp);
        serve(tcp);
    });
    (addr, handle)
}

/// A server-to-client frame header: unmasked, with `len` declared in the widest
/// form the length needs.
fn header(opcode: u8, fin: bool, len: u64) -> Vec<u8> {
    let mut head = vec![if fin { 0x80 } else { 0 } | opcode];
    if len < 126 {
        head.push(len as u8);
    } else if len <= u16::MAX as u64 {
        head.push(126);
        head.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        head.push(127);
        head.extend_from_slice(&len.to_be_bytes());
    }
    head
}

/// This process's resident bytes. The audit measured resident memory, so the
/// bound is stated in the same terms; a platform without a way to read it
/// reports zero and the test does not claim a memory figure it did not see.
#[cfg(target_os = "linux")]
fn resident_kib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(n) = rest.split_whitespace().next() {
                return n.parse().unwrap_or(0);
            }
        }
    }
    0
}

#[cfg(windows)]
fn resident_kib() -> u64 {
    use std::mem::size_of;

    #[repr(C)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_faults: u32,
        peak_working_set: usize,
        working_set: usize,
        quota_peak_paged: usize,
        quota_paged: usize,
        quota_peak_non_paged: usize,
        quota_non_paged: usize,
        pagefile: usize,
        peak_pagefile: usize,
    }

    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn K32GetProcessMemoryInfo(
            process: isize,
            counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
    }

    let mut counters = ProcessMemoryCounters {
        cb: size_of::<ProcessMemoryCounters>() as u32,
        page_faults: 0,
        peak_working_set: 0,
        working_set: 0,
        quota_peak_paged: 0,
        quota_paged: 0,
        quota_peak_non_paged: 0,
        quota_non_paged: 0,
        pagefile: 0,
        peak_pagefile: 0,
    };
    // SAFETY: `counters` is the layout the API documents, with `cb` set to its
    // own size, and the handle is this process.
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
    if ok == 0 {
        0
    } else {
        (counters.working_set / 1024) as u64
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
fn resident_kib() -> u64 {
    0
}

#[test]
fn a_declared_frame_above_the_ceiling_is_refused_at_the_read() {
    // The audit's relay: a gibibyte declared in the header, then a dribble.
    const DECLARED: u64 = 1 << 30;
    const DRIBBLE: usize = 24 * 1024 * 1024;

    let stop = Arc::new(AtomicBool::new(false));
    let relay_stop = Arc::clone(&stop);
    let (addr, relay) = relay(move |mut tcp| {
        tcp.write_all(&header(OP_BINARY, true, DECLARED)).unwrap();
        tcp.flush().unwrap();
        let chunk = vec![0u8; 256 * 1024];
        for _ in 0..DRIBBLE / chunk.len() {
            if relay_stop.load(Ordering::Relaxed) || tcp.write_all(&chunk).is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_secs(5));
    });

    let mut carrier = Carrier::connect(&addr, Duration::from_secs(1)).expect("upgrade");
    let before = resident_kib();
    let start = Instant::now();
    let err = carrier
        .recv()
        .expect_err("a message of a declared gibibyte must not be buffered");
    let elapsed = start.elapsed();
    let grew = resident_kib().saturating_sub(before);
    stop.store(true, Ordering::Relaxed);
    eprintln!("refused after {elapsed:?}, resident memory grew {grew} KiB");

    assert_eq!(io::ErrorKind::InvalidData, err.kind(), "{err}");
    assert!(err.to_string().contains("ceiling"), "{err}");
    assert!(err.to_string().contains(&DECLARED.to_string()), "{err}");
    assert!(
        err.to_string().contains(&MAX_MESSAGE.to_string()),
        "the refusal names the bound it holds: {err}"
    );

    // Refused at the read, not after the dribble and not at the deadline: the
    // relay would need half a second to send what the old path buffered.
    assert!(
        elapsed < Duration::from_millis(250),
        "the read waited {elapsed:?} for bytes it should have refused"
    );
    if before > 0 {
        assert!(
            grew < 8 * 1024,
            "the refusal held {grew} KiB resident, which is a buffer, not a bound"
        );
    }

    drop(carrier);
    relay.join().unwrap();
}

#[test]
fn a_frame_at_exactly_the_ceiling_arrives_whole() {
    let (addr, relay) = relay(|mut tcp| {
        tcp.write_all(&header(OP_BINARY, true, MAX_MESSAGE as u64))
            .unwrap();
        tcp.write_all(&vec![0xABu8; MAX_MESSAGE]).unwrap();
        tcp.flush().unwrap();
        thread::sleep(Duration::from_secs(2));
    });

    let mut carrier = Carrier::connect(&addr, Duration::from_secs(10)).expect("upgrade");
    let message = carrier
        .recv()
        .expect("a message at the ceiling is legal")
        .expect("the relay sent a message");
    assert_eq!(MAX_MESSAGE, message.len());
    assert!(message.iter().all(|b| *b == 0xAB));
    relay.join().unwrap();
}

#[test]
fn a_message_coalesced_from_legal_frames_arrives_whole() {
    // Three maximum-size WTP frame payloads in one fragmented message: each
    // piece is legal on its own, and the pieces together are still one message
    // the carrier must deliver, not a frame it must refuse.
    const PIECE: usize = 64 * 1024;

    let (addr, relay) = relay(|mut tcp| {
        for (index, fin) in [false, false, true].into_iter().enumerate() {
            let opcode = if index == 0 { OP_BINARY } else { OP_CONT };
            tcp.write_all(&header(opcode, fin, PIECE as u64)).unwrap();
            tcp.write_all(&vec![0x5Au8; PIECE]).unwrap();
        }
        tcp.flush().unwrap();
        thread::sleep(Duration::from_secs(2));
    });

    let mut carrier = Carrier::connect(&addr, Duration::from_secs(10)).expect("upgrade");
    let message = carrier
        .recv()
        .expect("a coalesced message of legal frames is legal")
        .expect("the relay sent a message");
    assert_eq!(3 * PIECE, message.len());
    relay.join().unwrap();
}

#[test]
fn a_coalesced_message_above_the_ceiling_is_refused() {
    let (addr, relay) = relay(|mut tcp| {
        tcp.write_all(&header(OP_BINARY, false, MAX_MESSAGE as u64))
            .unwrap();
        tcp.write_all(&vec![0u8; MAX_MESSAGE]).unwrap();
        tcp.write_all(&header(OP_CONT, true, 1)).unwrap();
        tcp.write_all(&[0u8]).unwrap();
        tcp.flush().unwrap();
        thread::sleep(Duration::from_secs(2));
    });

    let mut carrier = Carrier::connect(&addr, Duration::from_secs(10)).expect("upgrade");
    let err = match carrier.recv() {
        Err(e) => e,
        Ok(message) => panic!(
            "fragmentation walked a message past the ceiling: got {:?} bytes",
            message.map(|m| m.len())
        ),
    };
    assert_eq!(io::ErrorKind::InvalidData, err.kind(), "{err}");
    assert!(err.to_string().contains("ceiling"), "{err}");
    assert!(
        err.to_string().contains(&(MAX_MESSAGE + 1).to_string()),
        "{err}"
    );
    relay.join().unwrap();
}

#[test]
fn sending_holds_to_the_same_ceiling() {
    let (arrived, heard) = mpsc::channel::<u64>();
    let (addr, relay) = relay(move |mut tcp| {
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0u64;
        while total < MAX_MESSAGE as u64 + 14 {
            match tcp.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n as u64,
            }
        }
        let _ = arrived.send(total);
        thread::sleep(Duration::from_millis(200));
    });

    let mut carrier = Carrier::connect(&addr, Duration::from_secs(5)).expect("upgrade");
    let err = carrier
        .send(&vec![0u8; MAX_MESSAGE + 1])
        .expect_err("a message above the ceiling must not be written");
    assert_eq!(io::ErrorKind::InvalidData, err.kind(), "{err}");
    assert!(err.to_string().contains("ceiling"), "{err}");

    carrier
        .send(&vec![0u8; MAX_MESSAGE])
        .expect("a message at the ceiling is legal");

    // Exactly one legal message and nothing else: 2 header bytes, the 8-byte
    // declared length, the 4-byte mask, then the payload.
    let total = heard
        .recv_timeout(Duration::from_secs(10))
        .expect("the relay reads");
    assert_eq!(MAX_MESSAGE as u64 + 14, total);
    relay.join().unwrap();
}

#[test]
fn the_ceiling_is_sized_in_the_frames_a_wtp_session_allows() {
    let frame = wtp::Config::default().max_frame as usize;
    assert_eq!(
        64 * 1024,
        frame,
        "MAX_MESSAGE is stated as 32 frames of the default max_frame; a different \
         default means the number needs restating"
    );
    assert_eq!(MAX_MESSAGE, frame * 32);
}
