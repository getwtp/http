//! `wayfarer fetch <url>` — one HTTPS request through a relay, with timings.

use std::io::Write;
use std::process::ExitCode;
use std::time::Duration;

use wayfarer_http::{fetch_with_options, Options, Url};

const USAGE: &str = "\
usage: wayfarer fetch <url> [options]

options:
  --relay <host:port>   relay to use (default 127.0.0.1:8081)
  --body                write the response body to stdout
  --out <path>          write the response body to a file
  --max-body <bytes>    most body to accept (default 64 MiB)
  --timeout <secs>      give up on the whole fetch after this long (default 300)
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

    let response = match fetch_with_options(&relay, &url, &options) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("fetch failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    // The URL actually fetched: after a redirect this is where the body came
    // from, not what was typed.
    println!("{} {} {}", response.url, response.status, response.reason);
    for (name, value) in &response.headers {
        println!("  {name}: {value}");
    }
    println!(
        "  body: {} bytes, connect {}ms, tls {}ms, ttfb {}ms, total {}ms",
        response.body.len(),
        response.timings.connect.as_millis(),
        response.timings.tls.as_millis(),
        response.timings.ttfb.as_millis(),
        response.timings.total.as_millis(),
    );

    if let Some(path) = out_path {
        if let Err(e) = std::fs::write(&path, &response.body) {
            eprintln!("could not write {path}: {e}");
            return ExitCode::FAILURE;
        }
    }
    if show_body {
        let _ = std::io::stdout().write_all(&response.body);
    }

    if response.status >= 400 {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
