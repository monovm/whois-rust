//! The RFC 3912 WHOIS protocol over TCP port 43.
//!
//! The protocol is one line out, one document back, connection closed. That
//! simplicity is also its weakness: there is no status code, no content type and
//! no framing, so "the server refused to answer" and "the domain is free" arrive
//! looking identical. Distinguishing them is [`detect`](crate::detect)'s job;
//! this module's only responsibility is to come back with the bytes, or with an
//! error that says why it could not.

// `referral_host` is the only item here that does not need a runtime, and it is needed
// by the client whichever runtime is compiled in — so the transports and everything
// they use are gated, and it is not.
#[cfg(any(feature = "blocking", feature = "async"))]
use std::time::Instant;

#[cfg(any(feature = "blocking", feature = "async"))]
use crate::error::{Error, Result};
#[cfg(any(feature = "blocking", feature = "async"))]
use crate::registry::Endpoint;
#[cfg(any(feature = "blocking", feature = "async"))]
use crate::transport::{decode_bytes, Query, RawResponse, ResponseKind, TransportConfig};

/// What RFC 3912 says terminates a request.
#[cfg(any(feature = "blocking", feature = "async"))]
const REQUEST_TERMINATOR: &str = "\r\n";

/// A blocking WHOIS client.
///
/// ```
/// # #[cfg(feature = "blocking")] {
/// use std::time::Duration;
/// use monovm_whois::transport::{TransportConfig, Whois43Transport};
///
/// let transport = Whois43Transport::with_config(
///     TransportConfig::default().read_timeout(Duration::from_secs(20)),
/// );
/// # }
/// ```
#[cfg(feature = "blocking")]
#[derive(Debug, Clone, Default)]
pub struct Whois43Transport {
    config: TransportConfig,
}

#[cfg(feature = "blocking")]
impl Whois43Transport {
    /// A client with the default timeouts.
    pub fn new() -> Self {
        Whois43Transport::default()
    }

    /// A client with explicit timeouts.
    pub fn with_config(config: TransportConfig) -> Self {
        Whois43Transport { config }
    }

    /// The timeouts in force.
    pub fn config(&self) -> &TransportConfig {
        &self.config
    }
}

#[cfg(feature = "blocking")]
impl crate::transport::Transport for Whois43Transport {
    fn supports(&self, endpoint: &Endpoint) -> bool {
        endpoint.is_whois()
    }

    fn fetch(&self, query: &Query) -> Result<RawResponse> {
        use std::io::{Read, Write};
        use std::net::{TcpStream, ToSocketAddrs};

        let Endpoint::Whois(endpoint) = &query.endpoint else {
            return Err(unsupported(&query.endpoint));
        };

        let started = Instant::now();
        let address = endpoint.address();

        // Resolve first: `TcpStream::connect_timeout` needs a `SocketAddr`, and
        // connecting by name would apply the timeout per address rather than to
        // the whole attempt.
        let mut addresses = (endpoint.host(), endpoint.port())
            .to_socket_addrs()
            .map_err(|source| Error::Connect {
                server: address.clone(),
                source,
            })?;

        let socket_address = addresses.next().ok_or_else(|| Error::Connect {
            server: address.clone(),
            source: std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "host name resolved to no addresses",
            ),
        })?;

        let mut stream = TcpStream::connect_timeout(&socket_address, self.config.connect_timeout)
            .map_err(|source| Error::Connect {
            server: address.clone(),
            source,
        })?;

        stream
            .set_read_timeout(Some(self.config.read_timeout))
            .and_then(|()| stream.set_write_timeout(Some(self.config.read_timeout)))
            .map_err(|source| Error::Io {
                server: address.clone(),
                source,
            })?;

        let request = format!("{}{REQUEST_TERMINATOR}", query.wire_name);
        stream
            .write_all(request.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|source| classify_io(&address, source, started))?;

        let mut buffer = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => {
                    buffer.extend_from_slice(&chunk[..read]);
                    if buffer.len() >= self.config.max_response_bytes {
                        buffer.truncate(self.config.max_response_bytes);
                        break;
                    }
                }
                Err(error) => {
                    // Keep a partial record: a truncated response usually still
                    // carries the fields that decide the verdict, and reporting
                    // nothing would be strictly worse. With nothing buffered
                    // there is no answer to keep, so that is a real failure.
                    if buffer.is_empty() {
                        return Err(classify_io(&address, error, started));
                    }
                    break;
                }
            }
        }

        finish(query, buffer, started, &address)
    }

    fn name(&self) -> String {
        "whois43".to_string()
    }
}

/// A Tokio-based WHOIS client.
#[cfg(feature = "async")]
#[derive(Debug, Clone, Default)]
pub struct AsyncWhois43Transport {
    config: TransportConfig,
}

#[cfg(feature = "async")]
impl AsyncWhois43Transport {
    /// A client with the default timeouts.
    pub fn new() -> Self {
        AsyncWhois43Transport::default()
    }

    /// A client with explicit timeouts.
    pub fn with_config(config: TransportConfig) -> Self {
        AsyncWhois43Transport { config }
    }

    /// The timeouts in force.
    pub fn config(&self) -> &TransportConfig {
        &self.config
    }

    async fn fetch_inner(&self, query: &Query) -> Result<RawResponse> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let Endpoint::Whois(endpoint) = &query.endpoint else {
            return Err(unsupported(&query.endpoint));
        };

        let started = Instant::now();
        let address = endpoint.address();

        let connect = TcpStream::connect((endpoint.host(), endpoint.port()));
        let mut stream = match tokio::time::timeout(self.config.connect_timeout, connect).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(source)) => {
                return Err(Error::Connect {
                    server: address,
                    source,
                })
            }
            Err(_) => {
                return Err(Error::Timeout {
                    server: address,
                    elapsed: started.elapsed(),
                })
            }
        };

        let request = format!("{}{REQUEST_TERMINATOR}", query.wire_name);
        let write = async {
            stream.write_all(request.as_bytes()).await?;
            stream.flush().await
        };
        match tokio::time::timeout(self.config.read_timeout, write).await {
            Ok(Ok(())) => {}
            Ok(Err(source)) => {
                return Err(Error::Io {
                    server: address,
                    source,
                })
            }
            Err(_) => {
                return Err(Error::Timeout {
                    server: address,
                    elapsed: started.elapsed(),
                })
            }
        }

        let mut buffer = Vec::with_capacity(4096);
        // Bound the borrow of `buffer` to this statement, so the arms below can
        // look at what did arrive before the read failed or timed out.
        let read =
            tokio::time::timeout(self.config.read_timeout, stream.read_to_end(&mut buffer)).await;
        match read {
            Ok(Ok(_)) => {}
            // Same partial-record reasoning as the blocking path.
            Ok(Err(error)) if buffer.is_empty() => {
                return Err(classify_io(&address, error, started))
            }
            Err(_) if buffer.is_empty() => {
                return Err(Error::Timeout {
                    server: address,
                    elapsed: started.elapsed(),
                })
            }
            _ => {}
        }

        buffer.truncate(self.config.max_response_bytes);
        finish(query, buffer, started, &address)
    }
}

#[cfg(feature = "async")]
impl crate::transport::AsyncTransport for AsyncWhois43Transport {
    fn supports(&self, endpoint: &Endpoint) -> bool {
        endpoint.is_whois()
    }

    fn fetch<'a>(
        &'a self,
        query: &'a Query,
    ) -> crate::transport::BoxFuture<'a, Result<RawResponse>> {
        Box::pin(self.fetch_inner(query))
    }

    fn name(&self) -> String {
        "async-whois43".to_string()
    }
}

#[cfg(any(feature = "blocking", feature = "async"))]
fn unsupported(endpoint: &Endpoint) -> Error {
    Error::Definitions(format!("{endpoint} is not a WHOIS endpoint"))
}

/// Turn a read/write failure into the error that describes it best.
///
/// A timeout arrives as an ordinary `io::Error`, but callers treat the two very
/// differently — a timeout is worth retrying against the same server, a connection
/// reset usually means trying the next endpoint.
#[cfg(any(feature = "blocking", feature = "async"))]
fn classify_io(server: &str, error: std::io::Error, started: Instant) -> Error {
    use std::io::ErrorKind;

    match error.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => Error::Timeout {
            server: server.to_string(),
            elapsed: started.elapsed(),
        },
        _ => Error::Io {
            server: server.to_string(),
            source: error,
        },
    }
}

#[cfg(any(feature = "blocking", feature = "async"))]
fn finish(query: &Query, buffer: Vec<u8>, started: Instant, address: &str) -> Result<RawResponse> {
    let text = decode_bytes(&buffer);
    if text.trim().is_empty() {
        return Err(Error::EmptyResponse {
            server: address.to_string(),
        });
    }

    Ok(RawResponse::new(
        query.endpoint.clone(),
        ResponseKind::WhoisText,
        text,
        started.elapsed(),
    ))
}

/// Extract the referral to a registrar's own WHOIS server, if the record has one.
///
/// Thin registries — Verisign for `.com`, most notably — answer with the
/// registrar's name and a pointer, not the registrant's details. Following that
/// pointer is the difference between knowing a domain is taken and knowing who
/// holds it.
///
/// ```
/// use monovm_whois::transport::referral_host;
///
/// let record = "\
///    Domain Name: EXAMPLE.COM\r\n\
///    Registrar: Example Registrar, LLC\r\n\
///    Registrar WHOIS Server: whois.example-registrar.com\r\n";
/// assert_eq!(referral_host(record).as_deref(), Some("whois.example-registrar.com"));
/// ```
pub fn referral_host(record: &str) -> Option<String> {
    // In rough order of how often registries use them.
    const KEYS: [&str; 5] = [
        "registrar whois server",
        "whois server",
        "refer",
        "referralserver",
        "registrar whois",
    ];

    for line in record.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };

        // Registries that pad keys with dots (`whois server....:`) would
        // otherwise never match.
        let key = key
            .trim()
            .trim_end_matches(['.', '_', '-', ' '])
            .to_ascii_lowercase();
        if !KEYS.contains(&key.as_str()) {
            continue;
        }

        let value = value.trim();
        if value.is_empty() {
            continue;
        }

        // `refer:`/`referralserver:` values sometimes carry a scheme.
        let host = value
            .rsplit_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or(value)
            .split(['/', ' ', '\t'])
            .next()
            .unwrap_or(value);

        // Some registrars fill the field in with a placeholder rather than
        // leaving it out.
        let normalised = host.trim().trim_matches('.').to_ascii_lowercase();
        if normalised.is_empty() || !normalised.contains('.') || normalised == "not.applicable" {
            continue;
        }

        return Some(normalised);
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_registrar_referral() {
        let record = "Domain Name: EXAMPLE.COM\r\n\
                      Registrar WHOIS Server: whois.example-registrar.com\r\n\
                      Registrar URL: http://www.example.com\r\n";
        assert_eq!(
            referral_host(record).as_deref(),
            Some("whois.example-registrar.com")
        );
    }

    #[test]
    fn accepts_the_iana_spelling_with_a_scheme() {
        let record = "domain: EXAMPLE\nrefer: whois.example.net\n";
        assert_eq!(referral_host(record).as_deref(), Some("whois.example.net"));

        let arin = "ReferralServer: rwhois://rwhois.example.net:4321\n";
        assert_eq!(
            referral_host(arin).as_deref(),
            Some("rwhois.example.net:4321")
        );
    }

    #[test]
    fn tolerates_padded_keys() {
        let record = "whois server......: whois.example.net\n";
        assert_eq!(referral_host(record).as_deref(), Some("whois.example.net"));
    }

    #[test]
    fn ignores_empty_and_placeholder_values() {
        assert!(referral_host("Registrar WHOIS Server:\n").is_none());
        assert!(referral_host("Registrar WHOIS Server: not.applicable\n").is_none());
        // Not a host name, so following it would be a wasted connection.
        assert!(referral_host("Registrar WHOIS Server: localhost\n").is_none());
    }

    #[test]
    fn returns_none_when_there_is_no_referral() {
        assert!(referral_host("Domain Name: EXAMPLE.DE\nStatus: connect\n").is_none());
        assert!(referral_host("").is_none());
    }
}
