//! The command's argument handling: what counts as a URL, and what exits zero.

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wayfarer"))
        .args(args)
        .output()
        .expect("could not run the binary")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[test]
fn a_flag_it_does_not_know_is_an_error_not_the_url() {
    // The typo used to become the URL: the command fetched the flag's own text,
    // reported "not a URL" and never looked at the URL behind it.
    let out = run(&["fetch", "--relay=127.0.0.1:8081", "https://example.com/"]);

    assert_eq!(Some(2), out.status.code());
    assert!(
        stderr(&out).contains("unknown option: --relay=127.0.0.1:8081"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn two_urls_are_an_error() {
    let out = run(&["fetch", "https://example.com/", "https://example.test/"]);

    assert_eq!(Some(2), out.status.code());
    assert!(
        stderr(&out).contains("only one url can be fetched"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn an_argument_that_is_not_a_url_is_rejected() {
    let out = run(&["fetch", "example.com"]);

    assert_eq!(Some(2), out.status.code());
    assert!(stderr(&out).contains("not a URL"), "{}", stderr(&out));
}

#[test]
fn help_exits_zero() {
    let out = run(&["--help"]);

    assert_eq!(Some(0), out.status.code());
    assert!(
        stdout(&out).contains("usage: wayfarer fetch <url>"),
        "{}",
        stdout(&out)
    );
}

#[test]
fn a_timeout_without_a_number_is_an_error() {
    let out = run(&["fetch", "https://example.com/", "--timeout"]);

    assert_eq!(Some(2), out.status.code());
    assert!(
        stderr(&out).contains("--timeout needs a number of seconds"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn a_header_without_a_colon_is_an_error() {
    let out = run(&["fetch", "https://example.com/", "--header", "Range"]);

    assert_eq!(Some(2), out.status.code());
    assert!(
        stderr(&out).contains(r#"--header needs "name: value""#),
        "{}",
        stderr(&out)
    );
}

#[test]
fn a_range_that_is_not_a_byte_range_is_an_error() {
    let out = run(&["fetch", "https://example.com/", "--range", "bytes"]);

    assert_eq!(Some(2), out.status.code());
    assert!(
        stderr(&out).contains("--range needs a byte range"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn help_names_the_fields_and_the_range() {
    let out = run(&["--help"]);

    assert_eq!(Some(0), out.status.code());
    for option in ["--header", "--range", "--body", "--out"] {
        assert!(stdout(&out).contains(option), "{}", stdout(&out));
    }
}
