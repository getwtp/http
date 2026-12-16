//! `wayfarer fetch <url>` — one HTTP request through a relay, streamed.
//!
//! Stdout carries only the body this command was asked to write, so a body can
//! be piped into something else without the status line and headers landing in
//! it. Everything else — the status line, the headers, the timings, an error —
//! goes to stderr.

use std::io::{self, Read, Write};
use std::process::ExitCode;
use std::time::Duration;

use wayfarer_http::{fetch_with_options, Options, Request, Url};

const USAGE: &str = "\
usage: wayfarer fetch <url> [options]

options:
  --relay <host:port>     relay to use (default 127.0.0.1:8081)
  --header <name: value>  send a header (repeatable)
  --range <spec>          ask for bytes: 0-1023, 512-, or -256
  --body                  stream the response body to stdout
  --out <path>            stream the response body to a file
  --max-body <bytes>      most body to accept (default 64 MiB)
  --timeout <secs>        give up on the whole fetch after this long (default 300)

The status line, the headers and the timings go to stderr; stdout carries the
body and nothing else.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "-h" || a == "--help") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if args.is_empty() {
        eprint!("{USAGE}");
        return ExitCode::from(2);
    }
    if args[0] != "fetch" {
        eprintln!("unknown command: {}\n\n{USAGE}", args[0]);
        return ExitCode::from(2);
    }

    let mut url_arg = None;
    let mut relay = "127.0.0.1:8081".to_string();
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut range = None;
    let mut show_body = false;
    let mut out_path = None;
    let mut options = Options::default();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "--relay" => {
                i += 1;
                match args.get(i) {
                    Some(v) => relay = v.clone(),
                    None => {
                        eprintln!("--relay needs a value");
                        return ExitCode::from(2);
                    }
                }
            }
            "--header" => {
                i += 1;
                match args.get(i) {
                    Some(v) => match field(v) {
                        Some(field) => headers.push(field),
                        None => {
                            eprintln!("--header needs \"name: value\", got {v:?}");
                            return ExitCode::from(2);
                        }
                    },
                    None => {
                        eprintln!("--header needs \"name: value\"");
                        return ExitCode::from(2);
                    }
                }
            }
            "--range" => {
                i += 1;
                match args.get(i).and_then(|v| range_value(v)) {
                    Some(value) => range = Some(value),
                    None => {
                        eprintln!("--range needs a byte range such as 0-1023, 512- or -256");
                        return ExitCode::from(2);
                    }
                }
            }
            "--body" => show_body = true,
            "--out" => {
                i += 1;
                match args.get(i) {
                    Some(v) => out_path = Some(v.clone()),
                    None => {
                        eprintln!("--out needs a path");
                        return ExitCode::from(2);
                    }
                }
            }
            "--max-body" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse::<usize>().ok()) {
                    Some(bytes) => options.limits.max_body = bytes,
                    None => {
                        eprintln!("--max-body needs a byte count");
                        return ExitCode::from(2);
                    }
                }
            }
            "--timeout" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse::<u64>().ok()) {
                    Some(secs) => options.timeouts.total = Duration::from_secs(secs),
                    None => {
                        eprintln!("--timeout needs a number of seconds");
                        return ExitCode::from(2);
                    }
                }
            }
            other => {
                // A flag this command does not know is a typo, not a URL:
                // taking it as one fetched the flag's own text and never looked
                // at the URL behind it.
                if other.starts_with('-') {
                    eprintln!("unknown option: {other}\n\n{USAGE}");
                    return ExitCode::from(2);
                }
                if url_arg.is_some() {
                    eprintln!("only one url can be fetched\n\n{USAGE}");
                    return ExitCode::from(2);
                }
                url_arg = Some(other.to_string());
            }
        }
        i += 1;
    }

    let Some(url_arg) = url_arg else {
        eprintln!("no url given\n\n{USAGE}");
        return ExitCode::from(2);
    };

    let url = match Url::parse(&url_arg) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };

    let mut request = Request::get(&url);
    for (name, value) in headers {
        request = request.header(name, value);
    }
    if let Some(value) = range {
        request = request.header("Range", value);
    }

    let mut response = match fetch_with_options(&relay, &request, &options) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("fetch failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    // The URL actually fetched: after a redirect this is where the body came
    // from, not what was typed.
    eprintln!("{} {} {}", response.url, response.status, response.reason);
    for (name, value) in &response.headers {
        eprintln!("  {name}: {value}");
    }

    // Only now, with a head in hand, does anything get written: a failed fetch
    // must not leave an empty file or a body-looking stdout behind.
    let mut sinks: Vec<Box<dyn Write>> = Vec::new();
    if let Some(path) = out_path {
        match std::fs::File::create(&path) {
            Ok(file) => sinks.push(Box::new(file)),
            Err(e) => {
                eprintln!("could not write {path}: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    if show_body {
        sinks.push(Box::new(io::stdout()));
    }

    let mut written = 0usize;
    let mut buf = vec![0u8; 64 * 1024];
    let ended = loop {
        match response.body.read(&mut buf) {
            Ok(0) => break None,
            Ok(n) => {
                written += n;
                for sink in sinks.iter_mut() {
                    if let Err(e) = sink.write_all(&buf[..n]).and_then(|()| sink.flush()) {
                        eprintln!("could not write after {written} bytes: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            Err(e) => break Some(e),
        }
    };

    eprintln!(
        "  body: {written} bytes, connect {}ms, tls {}ms, ttfb {}ms, head {}ms",
        response.timings.connect.as_millis(),
        response.timings.tls.as_millis(),
        response.timings.ttfb.as_millis(),
        response.timings.total.as_millis(),
    );

    if let Some(e) = ended {
        // The bytes already on stdout are a prefix, never a whole body: saying
        // so on stderr and failing is the only honest ending a stream allows.
        eprintln!("body ended after {written} bytes: {e}");
        return ExitCode::FAILURE;
    }

    if response.status >= 400 {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Splits `name: value` into a field, trimming what the shell left around it.
fn field(text: &str) -> Option<(String, String)> {
    let (name, value) = text.split_once(':')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    Some((name.to_string(), value.trim().to_string()))
}

/// A `Range` value from `0-1023`, `512-`, `-256`, or a whole `bytes=...`.
fn range_value(spec: &str) -> Option<String> {
    let bytes = spec.trim();
    let spec = bytes.strip_prefix("bytes=").unwrap_or(bytes);
    let (from, to) = spec.split_once('-')?;
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if !digits(from) || !digits(to) || (from.is_empty() && to.is_empty()) {
        return None;
    }
    Some(format!("bytes={spec}"))
}
