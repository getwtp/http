//! TLS and HTTP/1.1 on top of a WTP socket.

pub mod carrier;
mod deadline;
pub mod http;
pub mod socket;
pub mod tls;
pub mod url;

pub use deadline::Timeouts;
pub use http::{
    fetch, fetch_with, fetch_with_options, Body, Limits, Options, Request, Response, Timings,
};
pub use url::Url;
