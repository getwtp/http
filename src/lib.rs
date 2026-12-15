//! TLS and HTTP/1.1 on top of a WTP socket.

pub mod carrier;
pub mod http;
pub mod socket;
pub mod tls;
pub mod url;

pub use http::{fetch, fetch_with, Limits, Response, Timings};
pub use url::Url;
