//! A single-purpose HTTP/1.1 POST over std::net.
//!
//! The sensor makes exactly one kind of request to exactly one endpoint, so an
//! HTTP client crate would be more dependency than the job needs. Responses are
//! read only far enough to learn the status line.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

pub fn post_json(
    target: &str,
    path: &str,
    body: &str,
    timeout: Duration,
) -> Result<(), String> {
    let addr = target
        .to_socket_addrs()
        .map_err(|e| format!("resolving {target}: {e}"))?
        .next()
        .ok_or_else(|| format!("no address for {target}"))?;

    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("connecting to {target}: {e}"))?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();

    let request = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {target}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("sending report: {e}"))?;

    let mut response = String::new();
    stream
        .take(512)
        .read_to_string(&mut response)
        .map_err(|e| format!("reading response: {e}"))?;

    let status = response.lines().next().unwrap_or_default();
    match status.split_whitespace().nth(1).and_then(|c| c.parse::<u16>().ok()) {
        Some(code) if code < 300 => Ok(()),
        Some(code) => Err(format!("orchestrator returned {code}")),
        None => Err(format!("unparseable response: {status:?}")),
    }
}
