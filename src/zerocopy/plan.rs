//! The bytes of a zero-copy decoy: a browser-shaped ClientHello for the decoy SNI, and the real
//! ClientHello re-framed so that its first TLS record is exactly as long as the decoy.
//!
//! Everything here is pure, so it is tested without a network.

use std::fmt;

use rand::RngCore;

/// TLS record header: content type (1), legacy version (2), length (2).
pub const RECORD_HEADER_LEN: usize = 5;
const CONTENT_HANDSHAKE: u8 = 0x16;
const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const MAX_HOST_NAME_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;

/// The decoy and the real bytes that take its place in the same sequence range, followed by the
/// rest of the real ClientHello.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecoyPlan {
    /// A complete ClientHello record naming the decoy SNI.
    pub decoy: Vec<u8>,
    /// The first record of the re-framed real ClientHello, `decoy.len()` bytes long.
    pub real: Vec<u8>,
    /// The remaining record of the real ClientHello. Never empty.
    pub tail: Vec<u8>,
}

/// Why a record cannot be sent behind a decoy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// The record is not one complete TLS handshake record starting with a ClientHello.
    NotClientHello,
    /// The real ClientHello must be longer than the decoy, so that a tail record remains.
    TooShort { real: usize, decoy: usize },
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotClientHello => write!(f, "the first record is not a whole TLS ClientHello"),
            Self::TooShort { real, decoy } => write!(
                f,
                "the {real} byte ClientHello is not longer than the {decoy} byte decoy"
            ),
        }
    }
}

impl std::error::Error for PlanError {}

/// Checks that `name` can be sent as an SNI host name (RFC 6066: a DNS name, not an IP address)
/// and returns it in lower case.
pub fn normalize_decoy_sni(name: &str) -> Result<String, String> {
    let name = name.trim_end_matches('.');
    if name.is_empty() || name.len() > MAX_HOST_NAME_LEN {
        return Err(format!(
            "decoy SNI must be 1 to {MAX_HOST_NAME_LEN} characters long"
        ));
    }
    if name.parse::<std::net::IpAddr>().is_ok() {
        return Err(format!(
            "decoy SNI {name} is an IP address, not a host name"
        ));
    }
    let labels_ok = name
        .split('.')
        .all(|label| !label.is_empty() && label.len() <= MAX_LABEL_LEN);
    let chars_ok = name
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.');
    if !labels_ok || !chars_ok {
        return Err(format!(
            "decoy SNI {name} is not a valid host name (letters, digits, '-' and '.' only, \
             labels of 1 to {MAX_LABEL_LEN} characters)"
        ));
    }
    Ok(name.to_ascii_lowercase())
}

/// Builds a TLS 1.3 ClientHello record for `sni` with the extensions a browser sends, so the
/// decoy does not stand out by its shape. The random, the session ID and the X25519 key share
/// are fresh on each call.
pub fn decoy_client_hello(sni: &str, rng: &mut impl RngCore) -> Vec<u8> {
    let mut random = [0u8; 32];
    rng.fill_bytes(&mut random);
    let mut session_id = [0u8; 32];
    rng.fill_bytes(&mut session_id);
    let mut key_share = [0u8; 32];
    rng.fill_bytes(&mut key_share);

    let name = sni.as_bytes();
    let mut server_name = Vec::with_capacity(name.len() + 5);
    push_u16(&mut server_name, name.len() + 3);
    server_name.push(0); // host_name
    push_u16(&mut server_name, name.len());
    server_name.extend_from_slice(name);

    let mut key_shares = Vec::with_capacity(38);
    push_u16(&mut key_shares, 36);
    key_shares.extend_from_slice(&[0x00, 0x1d, 0x00, 0x20]); // x25519, 32 byte key
    key_shares.extend_from_slice(&key_share);

    let mut exts = Vec::with_capacity(160 + name.len());
    push_extension(&mut exts, 0x0000, &server_name);
    push_extension(&mut exts, 0x0017, &[]); // extended_master_secret
    push_extension(&mut exts, 0xff01, &[0x00]); // renegotiation_info
    push_extension(
        &mut exts,
        0x000a, // supported_groups: x25519, secp256r1, secp384r1
        &[0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18],
    );
    push_extension(&mut exts, 0x000b, &[0x01, 0x00]); // ec_point_formats: uncompressed
    push_extension(&mut exts, 0x0023, &[]); // session_ticket
    push_extension(
        &mut exts,
        0x0010, // ALPN: h2, http/1.1
        b"\x00\x0c\x02h2\x08http/1.1",
    );
    push_extension(&mut exts, 0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00]); // status_request
    push_extension(
        &mut exts,
        0x000d, // signature_algorithms
        &[
            0x00, 0x10, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01,
            0x08, 0x06, 0x06, 0x01,
        ],
    );
    push_extension(&mut exts, 0x0012, &[]); // signed_certificate_timestamp
    push_extension(&mut exts, 0x0033, &key_shares);
    push_extension(&mut exts, 0x002d, &[0x01, 0x01]); // psk_key_exchange_modes: psk_dhe_ke
    push_extension(&mut exts, 0x002b, &[0x04, 0x03, 0x04, 0x03, 0x03]); // TLS 1.3, 1.2
    push_extension(&mut exts, 0x001b, &[0x02, 0x00, 0x02]); // compress_certificate: brotli

    const CIPHER_SUITES: [u8; 30] = [
        0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30, 0xcc,
        0xa9, 0xcc, 0xa8, 0xc0, 0x13, 0xc0, 0x14, 0x00, 0x9c, 0x00, 0x9d, 0x00, 0x2f, 0x00, 0x35,
    ];

    let mut body = Vec::with_capacity(110 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(&session_id);
    push_u16(&mut body, CIPHER_SUITES.len());
    body.extend_from_slice(&CIPHER_SUITES);
    body.extend_from_slice(&[0x01, 0x00]); // compression: null
    push_u16(&mut body, exts.len());
    body.extend_from_slice(&exts);

    let mut record = Vec::with_capacity(RECORD_HEADER_LEN + 4 + body.len());
    record.extend_from_slice(&[CONTENT_HANDSHAKE, 0x03, 0x01]);
    push_u16(&mut record, body.len() + 4);
    record.push(HANDSHAKE_CLIENT_HELLO);
    record.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    record.extend_from_slice(&body);
    record
}

/// Re-frames the real ClientHello `record` (one complete TLS record, header included) into two
/// records: the first exactly `decoy.len()` bytes long, the second holding the rest. TLS lets a
/// handshake message span records, so the server reassembles the same ClientHello.
pub fn plan(record: &[u8], decoy: Vec<u8>) -> Result<DecoyPlan, PlanError> {
    let header = record
        .get(..RECORD_HEADER_LEN)
        .ok_or(PlanError::NotClientHello)?;
    let declared = usize::from(u16::from_be_bytes([header[3], header[4]]));
    let payload = &record[RECORD_HEADER_LEN..];
    if header[0] != CONTENT_HANDSHAKE
        || payload.len() != declared
        || payload.first() != Some(&HANDSHAKE_CLIENT_HELLO)
    {
        return Err(PlanError::NotClientHello);
    }
    let first_len = decoy.len().saturating_sub(RECORD_HEADER_LEN);
    if decoy.len() <= RECORD_HEADER_LEN || payload.len() <= first_len {
        return Err(PlanError::TooShort {
            real: record.len(),
            decoy: decoy.len(),
        });
    }
    let (first, rest) = payload.split_at(first_len);
    let real = framed(header, first);
    let tail = framed(header, rest);
    debug_assert_eq!(real.len(), decoy.len());
    Ok(DecoyPlan { decoy, real, tail })
}

fn framed(header: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(RECORD_HEADER_LEN + payload.len());
    out.extend_from_slice(&header[..3]);
    push_u16(&mut out, payload.len());
    out.extend_from_slice(payload);
    out
}

fn push_u16(out: &mut Vec<u8>, value: usize) {
    out.extend_from_slice(&(value as u16).to_be_bytes());
}

fn push_extension(out: &mut Vec<u8>, ext_type: u16, data: &[u8]) {
    out.extend_from_slice(&ext_type.to_be_bytes());
    push_u16(out, data.len());
    out.extend_from_slice(data);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::find_client_hello_split_points;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    /// A ClientHello record of `payload_len` bytes after the header (fixed filler body).
    fn client_hello_record(payload_len: usize) -> Vec<u8> {
        let mut record = vec![CONTENT_HANDSHAKE, 0x03, 0x01];
        push_u16(&mut record, payload_len);
        record.push(HANDSHAKE_CLIENT_HELLO);
        record.extend((1..payload_len).map(|i| (i % 251) as u8));
        record
    }

    fn rng() -> StdRng {
        StdRng::seed_from_u64(7)
    }

    fn u16_at(b: &[u8], at: usize) -> usize {
        usize::from(u16::from_be_bytes([b[at], b[at + 1]]))
    }

    /// Returns the SNI host name of a ClientHello record and checks that every extension lies
    /// exactly within the declared extensions block.
    fn sni_of(record: &[u8]) -> String {
        let hello = &record[RECORD_HEADER_LEN..];
        let mut p = 4 + 2 + 32;
        p += 1 + usize::from(hello[p]); // session id
        p += 2 + u16_at(hello, p); // cipher suites
        p += 1 + usize::from(hello[p]); // compression methods
        let ext_end = p + 2 + u16_at(hello, p);
        assert_eq!(ext_end, hello.len(), "extensions must end the ClientHello");
        p += 2;
        let mut sni = None;
        while p < ext_end {
            let (kind, len) = (u16_at(hello, p), u16_at(hello, p + 2));
            if kind == 0 {
                // list length (2), name type (1), name length (2), name
                let name_len = u16_at(hello, p + 4 + 3);
                sni = Some(String::from_utf8(hello[p + 9..p + 9 + name_len].to_vec()).unwrap());
            }
            p += 4 + len;
        }
        assert_eq!(p, ext_end, "extension lengths must add up");
        sni.expect("no SNI extension")
    }

    #[test]
    fn decoy_is_a_well_formed_client_hello_for_the_sni() {
        let decoy = decoy_client_hello("www.example.com", &mut rng());
        assert_eq!(&decoy[..3], &[0x16, 0x03, 0x01]);
        let record_len = usize::from(u16::from_be_bytes([decoy[3], decoy[4]]));
        assert_eq!(decoy.len(), RECORD_HEADER_LEN + record_len);
        assert_eq!(decoy[5], HANDSHAKE_CLIENT_HELLO);
        let hs_len = u32::from_be_bytes([0, decoy[6], decoy[7], decoy[8]]) as usize;
        assert_eq!(hs_len, record_len - 4);
        assert_eq!(sni_of(&decoy), "www.example.com");
    }

    #[test]
    fn decoy_random_fields_change_but_the_shape_does_not() {
        let mut rng = rng();
        let a = decoy_client_hello("a.example", &mut rng);
        let b = decoy_client_hello("a.example", &mut rng);
        assert_eq!(a.len(), b.len());
        assert_ne!(a, b);
        // Everything but the random, the session ID and the key share stays the same. The key
        // share is followed by psk_key_exchange_modes (6), supported_versions (9) and
        // compress_certificate (7).
        let fixed = 5 + 4 + 2 + 32 + 1 + 32;
        let key_end = a.len() - (6 + 9 + 7);
        let key_start = key_end - 32;
        assert_eq!(a[..5 + 4 + 2], b[..5 + 4 + 2]);
        assert_eq!(a[fixed..key_start], b[fixed..key_start]);
        assert_eq!(a[key_end..], b[key_end..]);
        assert_ne!(a[key_start..key_end], b[key_start..key_end]);
        // The parser the splitter uses finds the SNI too.
        assert!(!find_client_hello_split_points(&a[RECORD_HEADER_LEN..]).is_empty());
    }

    #[test]
    fn plan_reframes_into_a_decoy_sized_record_and_a_tail() {
        let decoy = decoy_client_hello("decoy.example", &mut rng());
        let record = client_hello_record(1500);
        let plan = plan(&record, decoy.clone()).unwrap();

        assert_eq!(plan.decoy, decoy);
        assert_eq!(plan.real.len(), decoy.len());
        assert_eq!(&plan.real[..3], &record[..3]);
        assert_eq!(&plan.tail[..3], &record[..3]);

        // Each output record declares its own length correctly.
        for part in [&plan.real, &plan.tail] {
            let len = usize::from(u16::from_be_bytes([part[3], part[4]]));
            assert_eq!(part.len(), RECORD_HEADER_LEN + len);
        }

        // Stripping the two headers gives back the original handshake bytes.
        let mut joined = plan.real[RECORD_HEADER_LEN..].to_vec();
        joined.extend_from_slice(&plan.tail[RECORD_HEADER_LEN..]);
        assert_eq!(joined, record[RECORD_HEADER_LEN..]);
    }

    #[test]
    fn plan_keeps_the_original_record_version() {
        let mut record = client_hello_record(900);
        record[2] = 0x03;
        let plan = plan(&record, decoy_client_hello("d.example", &mut rng())).unwrap();
        assert_eq!(plan.real[2], 0x03);
        assert_eq!(plan.tail[2], 0x03);
    }

    #[test]
    fn plan_rejects_a_client_hello_no_longer_than_the_decoy() {
        let decoy = decoy_client_hello("decoy.example", &mut rng());
        let record = client_hello_record(decoy.len() - RECORD_HEADER_LEN);
        assert_eq!(
            plan(&record, decoy.clone()),
            Err(PlanError::TooShort {
                real: record.len(),
                decoy: decoy.len()
            })
        );
        // One byte longer leaves a one byte tail.
        let record = client_hello_record(decoy.len() - RECORD_HEADER_LEN + 1);
        let plan = plan(&record, decoy).unwrap();
        assert_eq!(plan.tail.len(), RECORD_HEADER_LEN + 1);
    }

    #[test]
    fn plan_rejects_what_is_not_one_whole_client_hello_record() {
        let decoy = decoy_client_hello("decoy.example", &mut rng());
        let record = client_hello_record(1000);

        let mut not_handshake = record.clone();
        not_handshake[0] = 0x17;
        let mut server_hello = record.clone();
        server_hello[5] = 0x02;
        let truncated = &record[..record.len() - 1];
        let mut with_extra = record.clone();
        with_extra.push(0);

        for bad in [
            &not_handshake[..],
            &server_hello[..],
            truncated,
            &with_extra[..],
            &record[..4],
            &[][..],
        ] {
            assert_eq!(
                plan(bad, decoy.clone()),
                Err(PlanError::NotClientHello),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn normalizes_and_validates_decoy_sni() {
        assert_eq!(
            normalize_decoy_sni("WWW.Example.COM.").as_deref(),
            Ok("www.example.com")
        );
        assert_eq!(normalize_decoy_sni("a-b.c1").as_deref(), Ok("a-b.c1"));
        for bad in [
            "",
            ".",
            "1.2.3.4",
            "::1",
            "a..b",
            "under_score.com",
            "sp ace.com",
            &"a".repeat(64),
            &format!("{}.com", "a.".repeat(126)),
        ] {
            assert!(
                normalize_decoy_sni(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }
}
