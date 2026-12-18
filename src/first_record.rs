//! The client's first TLS record: how it is read, and how it is sent upstream to evade DPI
//! (split into several records, or sent behind a zero-copy decoy ClientHello).

use tokio::io::{self, AsyncRead, AsyncWrite, AsyncWriteExt, WriteHalf};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::TcpStream;

use crate::limits::IdleGuard;
use crate::tls;
use crate::zerocopy::{DecoyPlan, ZeroCopySpoofer};

/// How `forward` sends the first TLS record it reads.
#[derive(Clone, Copy, Debug)]
pub enum FirstRecord<'a> {
    /// Forward everything unchanged.
    Pass,
    /// Split the record (`--chunk-size`, and at SNI/ECH boundaries with `--split-sni`).
    Split { chunk_size: usize, split_sni: bool },
    /// Send the ClientHello behind a zero-copy decoy (`--fake-sni-mode zerocopy`). With
    /// `split_tail: Some(chunk_size)` (`--split-sni`), the part after the decoy-sized first record
    /// is split at SNI/ECH boundaries and into records of at most `chunk_size` bytes, and a
    /// ClientHello that cannot carry a decoy is split whole, as `Split` would.
    Decoy {
        spoofer: &'a ZeroCopySpoofer,
        split_tail: Option<usize>,
    },
}

impl FirstRecord<'_> {
    pub fn is_pass(&self) -> bool {
        matches!(self, Self::Pass)
    }
}

/// A tunnel writer. The zero-copy decoy needs the TCP socket underneath it.
pub trait TunnelWriter: AsyncWrite + Unpin {
    fn tcp_stream(&self) -> Option<&TcpStream> {
        None
    }
}

impl TunnelWriter for OwnedWriteHalf {
    fn tcp_stream(&self) -> Option<&TcpStream> {
        Some(self.as_ref())
    }
}

impl<T: AsyncRead + AsyncWrite> TunnelWriter for WriteHalf<T> {}

/// The start of a stream, read far enough to know whether it opens with a TLS handshake record.
#[derive(Debug, PartialEq, Eq)]
pub enum FirstRead {
    /// The peer closed before sending anything.
    Eof,
    /// The peer closed in the middle of the first TLS record: these are all its bytes.
    Truncated(Vec<u8>),
    /// Not a TLS handshake record; forward these bytes unchanged.
    Other(Vec<u8>),
    /// `bytes[..record_len]` is one whole TLS handshake record; anything after it came with it.
    Tls { bytes: Vec<u8>, record_len: usize },
}

/// Reads one TLS handshake record when the stream starts with one. Non-TLS traffic returns after
/// the first read, so protocols that wait for the server are not blocked.
pub async fn read_first_record<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    idle: &IdleGuard<'_>,
) -> io::Result<FirstRead> {
    let n = idle.read(reader, buf).await?;
    if n == 0 {
        return Ok(FirstRead::Eof);
    }
    let mut bytes = buf[..n].to_vec();
    if bytes[0] != 0x16 {
        return Ok(FirstRead::Other(bytes));
    }
    if !fill_to(reader, buf, idle, &mut bytes, 5).await? {
        return Ok(FirstRead::Truncated(bytes));
    }
    let header = [bytes[0], bytes[1], bytes[2]];
    if !tls::is_tls_handshake(&header) {
        return Ok(FirstRead::Other(bytes));
    }
    let record_len = 5 + usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
    if !fill_to(reader, buf, idle, &mut bytes, record_len).await? {
        return Ok(FirstRead::Truncated(bytes));
    }
    Ok(FirstRead::Tls { bytes, record_len })
}

/// Reads until `bytes` holds `want` bytes; false when the peer closes first.
async fn fill_to<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    idle: &IdleGuard<'_>,
    bytes: &mut Vec<u8>,
    want: usize,
) -> io::Result<bool> {
    while bytes.len() < want {
        let n = idle.read(reader, buf).await?;
        if n == 0 {
            return Ok(false);
        }
        bytes.extend_from_slice(&buf[..n]);
    }
    Ok(true)
}

/// Sends one whole TLS handshake `record` as `mode` says.
pub async fn send_first_record<W: TunnelWriter>(
    writer: &mut W,
    mode: FirstRecord<'_>,
    record: &[u8],
    idle: &IdleGuard<'_>,
) -> io::Result<()> {
    match mode {
        FirstRecord::Pass => idle.write_all(writer, record).await,
        FirstRecord::Split {
            chunk_size,
            split_sni,
        } => send_split(writer, record, chunk_size, split_sni, idle).await,
        FirstRecord::Decoy {
            spoofer,
            split_tail,
        } => send_behind_decoy(writer, spoofer, split_tail, record, idle).await,
    }
}

/// Sends `record` split into records of at most `chunk_size` bytes, and at its SNI/ECH
/// boundaries with `split_sni`.
async fn send_split<W: TunnelWriter>(
    writer: &mut W,
    record: &[u8],
    chunk_size: usize,
    split_sni: bool,
    idle: &IdleGuard<'_>,
) -> io::Result<()> {
    let header = [record[0], record[1], record[2]];
    let payload = &record[5..];
    let records = tls::split_tls_record(&header, payload, chunk_size, split_sni);
    log::debug!(
        "Split TLS ClientHello ({} bytes) into {} records (split_sni={split_sni})",
        payload.len(),
        records.len()
    );
    for part in records {
        idle.write_all(writer, &part).await?;
        writer.flush().await?;
    }
    Ok(())
}

/// Sends `record` behind a zero-copy decoy. A record that cannot carry one (not a ClientHello,
/// no longer than the decoy, or a non-TCP upstream) is sent without it: unchanged, or with
/// `split_tail` split as `--split-sni` alone would. A failure once the decoy is under way fails
/// the connection, since the decoy may still be queued.
async fn send_behind_decoy<W: TunnelWriter>(
    writer: &mut W,
    spoofer: &ZeroCopySpoofer,
    split_tail: Option<usize>,
    record: &[u8],
    idle: &IdleGuard<'_>,
) -> io::Result<()> {
    let plan = match spoofer.plan(record) {
        Ok(plan) => plan,
        Err(e) => {
            log::warn!(
                "zero-copy SNI spoofing skipped: {e}; {}",
                fallback(split_tail)
            );
            return send_without_decoy(writer, split_tail, record, idle).await;
        }
    };
    let Some(stream) = writer.tcp_stream() else {
        log::warn!(
            "zero-copy SNI spoofing needs a TCP upstream; {}",
            fallback(split_tail)
        );
        return send_without_decoy(writer, split_tail, record, idle).await;
    };
    spoofer
        .send_decoy(stream, &plan)
        .await
        .map_err(|e| io::Error::new(e.kind(), format!("zero-copy SNI spoofing failed: {e}")))?;
    idle.activity.touch();
    // The rest follows at once: the server SACKs it, which retransmits the real first record.
    let tail = tail_records(record, &plan, split_tail);
    if tail.len() > 1 {
        log::debug!(
            "Split the ClientHello after the decoy into {} records",
            tail.len()
        );
    }
    for part in &tail {
        idle.write_all(writer, part).await?;
        writer.flush().await?;
    }
    Ok(())
}

/// Sends `record` when no decoy can carry it: split at SNI/ECH boundaries and into records of
/// at most `chunk_size` bytes with `split_tail: Some(chunk_size)`, so `--split-sni` still
/// protects it; otherwise unchanged.
async fn send_without_decoy<W: TunnelWriter>(
    writer: &mut W,
    split_tail: Option<usize>,
    record: &[u8],
    idle: &IdleGuard<'_>,
) -> io::Result<()> {
    match split_tail {
        Some(chunk_size) => send_split(writer, record, chunk_size, true, idle).await,
        None => idle.write_all(writer, record).await,
    }
}

/// How [`send_without_decoy`] sends the record, for the warning.
fn fallback(split_tail: Option<usize>) -> &'static str {
    match split_tail {
        Some(_) => "split at the SNI instead",
        None => "sent unchanged",
    }
}

/// The records that follow the decoy-sized first record of `record`: `plan.tail`, or with
/// `split_tail: Some(chunk_size)` the same bytes split at the SNI/ECH boundaries that fall in
/// them, so a real SNI past the decoy is not sent whole.
fn tail_records(record: &[u8], plan: &DecoyPlan, split_tail: Option<usize>) -> Vec<Vec<u8>> {
    match split_tail {
        None => vec![plan.tail.clone()],
        Some(chunk_size) => {
            let header = [record[0], record[1], record[2]];
            let skip = plan.real.len() - 5;
            tls::split_tls_record_tail(&header, &record[5..], skip, chunk_size)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Activity;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn record(payload_len: usize) -> Vec<u8> {
        let mut r = vec![0x16, 0x03, 0x01];
        r.extend_from_slice(&(payload_len as u16).to_be_bytes());
        r.push(0x01);
        r.resize(5 + payload_len, 0x42);
        r
    }

    /// Feeds `chunks` to `read_first_record` as separate reads, then closes.
    async fn read_from(chunks: Vec<Vec<u8>>) -> FirstRead {
        let (mut tx, mut rx) = tokio::io::duplex(64 * 1024);
        let writer = tokio::spawn(async move {
            for chunk in chunks {
                tx.write_all(&chunk).await.unwrap();
                tx.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let activity = Activity::new();
        let idle = IdleGuard {
            idle: Duration::from_secs(5),
            activity: &activity,
        };
        let mut buf = [0u8; 4096];
        let res = read_first_record(&mut rx, &mut buf, &idle).await.unwrap();
        writer.await.unwrap();
        res
    }

    #[tokio::test]
    async fn reads_a_record_split_across_reads() {
        let r = record(3000);
        let res = read_from(vec![r[..3].to_vec(), r[3..100].to_vec(), r[100..].to_vec()]).await;
        assert_eq!(
            res,
            FirstRead::Tls {
                bytes: r.clone(),
                record_len: r.len()
            }
        );
    }

    #[tokio::test]
    async fn keeps_bytes_that_follow_the_record() {
        let mut r = record(200);
        r.extend_from_slice(b"extra");
        let res = read_from(vec![r.clone()]).await;
        assert_eq!(
            res,
            FirstRead::Tls {
                bytes: r.clone(),
                record_len: r.len() - 5
            }
        );
    }

    #[tokio::test]
    async fn passes_non_tls_traffic_after_one_read() {
        assert_eq!(
            read_from(vec![b"SSH-2.0-x\r\n".to_vec()]).await,
            FirstRead::Other(b"SSH-2.0-x\r\n".to_vec())
        );
        // 0x16 but not a TLS version.
        assert_eq!(
            read_from(vec![vec![0x16, 0x07, 0x00, 0x00, 0x01]]).await,
            FirstRead::Other(vec![0x16, 0x07, 0x00, 0x00, 0x01])
        );
    }

    #[tokio::test]
    async fn reports_eof_and_truncation() {
        assert_eq!(read_from(vec![]).await, FirstRead::Eof);
        assert_eq!(
            read_from(vec![vec![0x16, 0x03]]).await,
            FirstRead::Truncated(vec![0x16, 0x03])
        );
        let r = record(100);
        assert_eq!(
            read_from(vec![r[..50].to_vec()]).await,
            FirstRead::Truncated(r[..50].to_vec())
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn decoy_mode_sends_the_reframed_client_hello_over_tcp() {
        use crate::zerocopy::DropMethod;
        use tokio::net::TcpListener;

        let spoofer = ZeroCopySpoofer::new("decoy.example", DropMethod::Md5).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (_reader, mut writer) = client.unwrap().into_split();
        let (mut server, _) = accepted.unwrap();

        let activity = Activity::new();
        let idle = IdleGuard {
            idle: Duration::from_secs(5),
            activity: &activity,
        };
        let hello = record(1500);
        send_first_record(
            &mut writer,
            FirstRecord::Decoy {
                spoofer: &spoofer,
                split_tail: None,
            },
            &hello,
            &idle,
        )
        .await
        .unwrap();
        writer.shutdown().await.unwrap();

        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), server.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        // Two records whose payloads join back into the original ClientHello.
        let first_len = 5 + usize::from(u16::from_be_bytes([got[3], got[4]]));
        assert!(first_len < got.len());
        let mut payload = got[5..first_len].to_vec();
        payload.extend_from_slice(&got[first_len + 5..]);
        assert_eq!(payload, hello[5..]);
        assert!(!got.windows(13).any(|w| w == b"decoy.example"));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn decoy_mode_sends_unusable_records_unchanged() {
        use crate::zerocopy::DropMethod;

        let spoofer = ZeroCopySpoofer::new("decoy.example", DropMethod::Md5).unwrap();
        let (tx, mut rx) = tokio::io::duplex(64 * 1024);
        let (_r, mut writer) = tokio::io::split(tx);
        let activity = Activity::new();
        let idle = IdleGuard {
            idle: Duration::from_secs(5),
            activity: &activity,
        };
        // Too short to hold a decoy, and a non-TCP writer: both go out unchanged.
        let short = record(40);
        send_first_record(
            &mut writer,
            FirstRecord::Decoy {
                spoofer: &spoofer,
                split_tail: None,
            },
            &short,
            &idle,
        )
        .await
        .unwrap();
        let long = record(1500);
        send_first_record(
            &mut writer,
            FirstRecord::Decoy {
                spoofer: &spoofer,
                split_tail: None,
            },
            &long,
            &idle,
        )
        .await
        .unwrap();
        let mut got = vec![0u8; short.len() + long.len()];
        rx.read_exact(&mut got).await.unwrap();
        assert_eq!(got[..short.len()], short[..]);
        assert_eq!(got[short.len()..], long[..]);
    }

    /// With `--split-sni`, a ClientHello that cannot carry a decoy (too short, or a non-TCP
    /// upstream) is split exactly as plain `--split-sni` splits it, never sent whole.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn decoy_mode_falls_back_to_the_split_with_split_sni() {
        use crate::tls::test_support::client_hello_record;
        use crate::zerocopy::DropMethod;

        let sni = b"blocked.example.com";
        let spoofer = ZeroCopySpoofer::new("decoy.example", DropMethod::Md5).unwrap();
        let (tx, mut rx) = tokio::io::duplex(64 * 1024);
        let (_r, mut writer) = tokio::io::split(tx);
        let activity = Activity::new();
        let idle = IdleGuard {
            idle: Duration::from_secs(5),
            activity: &activity,
        };
        let chunk_size = 500;
        let mode = FirstRecord::Decoy {
            spoofer: &spoofer,
            split_tail: Some(chunk_size),
        };
        // Too short to hold a decoy; then long enough, but over a non-TCP writer.
        let short = client_hello_record("blocked.example.com", 0);
        assert!(spoofer.plan(&short).is_err());
        let long = client_hello_record("blocked.example.com", 600);
        assert!(spoofer.plan(&long).is_ok());

        for hello in [&short, &long] {
            send_first_record(&mut writer, mode, hello, &idle)
                .await
                .unwrap();
            let header = [hello[0], hello[1], hello[2]];
            let expected = tls::split_tls_record(&header, &hello[5..], chunk_size, true);
            assert!(expected.len() >= 2);

            let mut got = vec![0u8; expected.iter().map(Vec::len).sum()];
            rx.read_exact(&mut got).await.unwrap();
            assert_eq!(got, expected.concat());
            let payloads = record_payloads(&got);
            assert!(payloads
                .iter()
                .all(|p| !p.windows(sni.len()).any(|w| w == sni)));
            assert_eq!(payloads.concat(), hello[5..]);
        }
    }

    /// The records a server received: each one's payload, in order.
    fn record_payloads(mut stream: &[u8]) -> Vec<Vec<u8>> {
        let mut payloads = Vec::new();
        while !stream.is_empty() {
            let len = 5 + usize::from(u16::from_be_bytes([stream[3], stream[4]]));
            payloads.push(stream[5..len].to_vec());
            stream = &stream[len..];
        }
        payloads
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn tail_records_split_an_sni_that_lies_past_the_decoy() {
        use crate::tls::test_support::client_hello_record;
        use crate::zerocopy::DropMethod;

        let sni = b"blocked.example.com";
        let spoofer = ZeroCopySpoofer::new("decoy.example", DropMethod::Md5).unwrap();
        // 600 bytes of padding put the real SNI well past the ~280 byte decoy.
        let hello = client_hello_record("blocked.example.com", 600);
        let plan = spoofer.plan(&hello).unwrap();
        assert!(plan.tail.windows(sni.len()).any(|w| w == sni));

        assert_eq!(tail_records(&hello, &plan, None), vec![plan.tail.clone()]);

        let split = tail_records(&hello, &plan, Some(16 * 1024));
        assert_eq!(split.len(), 2);
        assert!(split
            .iter()
            .all(|r| !r.windows(sni.len()).any(|w| w == sni)));
        let joined: Vec<u8> = record_payloads(&split.concat()).concat();
        assert_eq!(joined, plan.tail[5..]);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn tail_records_split_only_at_points_inside_the_tail() {
        use crate::tls::test_support::{client_hello, record_of};
        use crate::zerocopy::DropMethod;

        let spoofer = ZeroCopySpoofer::new("decoy.example", DropMethod::Md5).unwrap();
        // The SNI comes first, inside the decoy-sized record; a 400 byte ECH extension makes
        // the tail and holds its only split point.
        let name = "blocked.example.com";
        let hello = record_of(client_hello(name, Some(&[0x22; 400]), 0));
        let plan = spoofer.plan(&hello).unwrap();
        assert!(plan.real.windows(name.len()).any(|w| w == name.as_bytes()));

        let split = tail_records(&hello, &plan, Some(16 * 1024));
        assert_eq!(split.len(), 2);
        assert_eq!(record_payloads(&split.concat()).concat(), plan.tail[5..]);
    }

    /// The real SNI past the decoy goes out split across records when `split_tail` is set.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn decoy_mode_splits_the_tail_over_tcp() {
        use crate::tls::test_support::client_hello_record;
        use crate::zerocopy::DropMethod;
        use tokio::net::TcpListener;

        let spoofer = ZeroCopySpoofer::new("decoy.example", DropMethod::Md5).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (_reader, mut writer) = client.unwrap().into_split();
        let (mut server, _) = accepted.unwrap();

        let activity = Activity::new();
        let idle = IdleGuard {
            idle: Duration::from_secs(5),
            activity: &activity,
        };
        let sni = b"blocked.example.com";
        let hello = client_hello_record("blocked.example.com", 600);
        let mode = FirstRecord::Decoy {
            spoofer: &spoofer,
            split_tail: Some(500),
        };
        send_first_record(&mut writer, mode, &hello, &idle)
            .await
            .unwrap();
        writer.shutdown().await.unwrap();

        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), server.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        let payloads = record_payloads(&got);
        assert!(payloads.len() >= 3, "decoy-sized record plus a split tail");
        assert!(payloads
            .iter()
            .all(|p| !p.windows(sni.len()).any(|w| w == sni)));
        assert_eq!(payloads.concat(), hello[5..]);
        assert!(!got.windows(13).any(|w| w == b"decoy.example"));
    }
}
