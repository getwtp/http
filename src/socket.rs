//! A blocking socket over one WTP stream.
//!
//! `Sock` implements `Read`/`Write`, which is all `rustls` and the HTTP client
//! need. Blocking is honest here: this binary has one connection and nothing
//! else to do, so waiting is the correct behaviour.

use std::io::{self, Read, Write};
use std::time::Duration;

use wtp::{Client, Config, ConnectOpts, StreamId};

use crate::carrier::Carrier;

pub struct Conn {
    client: Client,
    carrier: Carrier,
}

impl Conn {
    /// Connects to the relay and completes the WTP handshake.
    pub fn open(relay: &str) -> io::Result<Self> {
        let carrier = Carrier::connect(relay)?;
        let mut conn = Self {
            client: Client::new(Config::default()),
            carrier,
        };
        conn.pump_out()?;
        while !conn.client.is_ready() {
            conn.pump_in()?;
        }
        Ok(conn)
    }

    pub fn open_stream(mut self, host: &str, port: u16) -> io::Result<Sock> {
        let id = self
            .client
            .open(host, port, ConnectOpts::default())
            .map_err(to_io)?;
        self.pump_out()?;
        Ok(Sock {
            conn: self,
            id,
            eof: false,
        })
    }

    fn pump_out(&mut self) -> io::Result<()> {
        let out = self.client.take_output();
        if !out.is_empty() {
            self.carrier.send(&out)?;
        }
        Ok(())
    }

    fn pump_in(&mut self) -> io::Result<()> {
        match self.carrier.recv()? {
            Some(bytes) => self.client.on_bytes(&bytes).map_err(to_io),
            None => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "relay closed the connection",
            )),
        }
    }
}

pub struct Sock {
    conn: Conn,
    id: StreamId,
    eof: bool,
}

impl Sock {
    pub fn id(&self) -> StreamId {
        self.id
    }

    /// Half-closes our direction.
    pub fn fin(&mut self) -> io::Result<()> {
        self.conn.client.fin(self.id).map_err(to_io)?;
        self.conn.pump_out()
    }
}

impl Read for Sock {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.eof {
            return Ok(0);
        }
        loop {
            match self.conn.client.read(self.id, out) {
                Ok(0) => {
                    self.eof = true;
                    return Ok(0);
                }
                Ok(n) => {
                    // Reading is what consumes the window, so the credit frames
                    // this produced have to leave now or the relay will stall.
                    self.conn.pump_out()?;
                    return Ok(n);
                }
                Err(e) if e.code == 0 => self.conn.pump_in()?,
                Err(e) => return Err(to_io(e)),
            }
        }
    }
}

impl Write for Sock {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        loop {
            match self.conn.client.write(self.id, data) {
                Ok(0) => {
                    // Out of credit: drain what we have, then wait for a WINDOW.
                    self.conn.pump_out()?;
                    self.conn.pump_in()?;
                    std::thread::sleep(Duration::from_millis(1));
                }
                Ok(n) => {
                    self.conn.pump_out()?;
                    return Ok(n);
                }
                Err(e) => return Err(to_io(e)),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.conn.pump_out()
    }
}

fn to_io(e: wtp::Error) -> io::Error {
    let kind = match e.code {
        wtp::code::DEST_REFUSED => io::ErrorKind::ConnectionRefused,
        wtp::code::DEST_TIMEOUT => io::ErrorKind::TimedOut,
        wtp::code::DEST_UNREACHABLE => io::ErrorKind::HostUnreachable,
        0 => io::ErrorKind::WouldBlock,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, e.to_string())
}
