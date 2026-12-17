use base64::Engine;
use bytes::Bytes;
use oproxy::protocol::{
    build_call_exception, BodyFraming, Frame, FrameReader, END_MARKER, HELLO, HTTP_PREFIX, PING,
    POST_PREFIX,
};
use oproxy::types::{RequestContext, RequestMetadata};
use oproxy::xml_parser::{
    extract_request_context_from_bytes, inspect_xml_preamble, XmlPreambleOutcome,
};
use std::io::Cursor;
use std::path::PathBuf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_HEADER_BYTES: usize = 65536;
const MAX_PREAMBLE_BYTES: usize = 65536;
const MAX_FIELD_BYTES: usize = 65536;
const MAX_XML_DEPTH: usize = 32;
const MAX_BODY_BYTES: u64 = 2 * 1024 * 1024 * 1024;

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Chunked AsyncRead helper to test fragmented TCP reads.
struct ChunkedReader {
    chunks: Vec<Vec<u8>>,
    pos_chunk: usize,
    pos_in_chunk: usize,
}

impl ChunkedReader {
    fn new(chunks: Vec<Vec<u8>>) -> Self {
        Self {
            chunks,
            pos_chunk: 0,
            pos_in_chunk: 0,
        }
    }
}

impl tokio::io::AsyncRead for ChunkedReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        while self.pos_chunk < self.chunks.len() {
            let (to_copy, chunk_len) = {
                let chunk = &self.chunks[self.pos_chunk];
                if self.pos_in_chunk < chunk.len() {
                    let avail = &chunk[self.pos_in_chunk..];
                    let to_copy = avail.len().min(buf.remaining());
                    buf.put_slice(&avail[..to_copy]);
                    (Some(to_copy), chunk.len())
                } else {
                    (None, 0)
                }
            };
            if let Some(to_copy) = to_copy {
                self.pos_in_chunk += to_copy;
                if self.pos_in_chunk == chunk_len {
                    self.pos_chunk += 1;
                    self.pos_in_chunk = 0;
                }
                return std::task::Poll::Ready(Ok(()));
            }
            self.pos_chunk += 1;
            self.pos_in_chunk = 0;
        }
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn test_binary_passthrough() {
    // Port of test_binary_passthrough / РўРµСЃС‚Р”РѕР»Р¶РµРЅ_РџРµСЂРµРґР°С‚СЊРњР°СЂРєРµСЂР’РЅСѓС‚СЂРёР”РІРѕРёС‡РЅРѕРіРѕРўРµР»Р°:
    // POST with Content-Type: application/octet-stream and Content-Length: 6 containing END_MARKER inside body.
    let header = b"POST  HTTP/1.1\r\nContent-Length: 6\r\nContent-Type: application/octet-stream\r\n\r\n";
    let body_payload = [0xAA, 0x66, 0x53, 0xB2, 0xA6, 0xBB];
    let chunks = vec![
        header.to_vec(),
        [body_payload.as_slice(), &END_MARKER[..2]].concat(),
        END_MARKER[2..].to_vec(),
    ];

    let mut reader = FrameReader::new(ChunkedReader::new(chunks), MAX_HEADER_BYTES);
    let frame = reader.next_frame().await.unwrap().unwrap();
    match frame {
        Frame::MessageHeader {
            raw_header,
            framing,
        } => {
            assert_eq!(raw_header.as_ref(), header);
            assert_eq!(framing, BodyFraming::BinaryLength(6));
            let mut out = Vec::new();
            let streamed = reader
                .stream_rest_to(&[], framing, MAX_BODY_BYTES, &mut out)
                .await
                .unwrap();
            assert_eq!(streamed, 10);
            assert_eq!(&out[..6], &body_payload);
            assert_eq!(&out[6..], &END_MARKER);
        }
        other => panic!("expected MessageHeader, got {other:?}"),
    }
    assert!(reader.next_frame().await.unwrap().is_none());
}

#[tokio::test]
async fn test_opaque_response_streams_before_terminator() {
    // UnlengthenedOpaque / HTTP without Content-Length must stream chunks immediately before END_MARKER arrives.
    let (mut writer_end, reader_end) = tokio::io::duplex(4096);
    let (mut out_writer, mut out_reader) = tokio::io::duplex(4096);

    let reader_task = tokio::spawn(async move {
        let mut fr = FrameReader::new(reader_end, MAX_HEADER_BYTES);
        let frame = fr.next_frame().await.unwrap().unwrap();
        let framing = match frame {
            Frame::MessageHeader { framing, .. } => framing,
            _ => panic!("expected MessageHeader"),
        };
        assert_eq!(framing, BodyFraming::UnlengthenedOpaque);
        fr.stream_rest_to(&[], framing, MAX_BODY_BYTES, &mut out_writer)
            .await
            .unwrap()
    });

    // Write first opaque chunk without END_MARKER
    writer_end.write_all(b"OPAQUE_CHUNK_1").await.unwrap();
    writer_end.flush().await.unwrap();

    let mut recv_buf = [0u8; 64];
    let n = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        out_reader.read(&mut recv_buf),
    )
    .await
    .expect("chunk 1 must stream before END_MARKER")
    .unwrap();
    assert_eq!(&recv_buf[..n], b"OPAQUE_CHUNK_1");

    // Now send END_MARKER
    writer_end.write_all(&END_MARKER).await.unwrap();
    writer_end.shutdown().await.unwrap();

    let total = reader_task.await.unwrap();
    assert_eq!(total as usize, b"OPAQUE_CHUNK_1".len() + END_MARKER.len());

    let n2 = out_reader.read(&mut recv_buf).await.unwrap();
    assert_eq!(&recv_buf[..n2], &END_MARKER);
}

#[tokio::test]
async fn test_fragmented_hello_and_signatures() {
    assert_eq!(HELLO, [0x53, 0xF5, 0xC6, 0x1A, 0x7B]);
    assert_eq!(END_MARKER, [0x66, 0x53, 0xB2, 0xA6]);
    assert_eq!(PING, [0x21, 0x47, 0x54, 0xB3]);
    assert_eq!(POST_PREFIX, *b"POST");
    assert_eq!(HTTP_PREFIX, *b"HTTP");

    // Fragmented PINGs: 2 bytes + 6 bytes (2nd half of ping1 + full ping2)
    let chunks = vec![vec![0x21, 0x47], vec![0x54, 0xB3, 0x21, 0x47, 0x54, 0xB3]];
    let mut reader = FrameReader::new(ChunkedReader::new(chunks), MAX_HEADER_BYTES);
    assert_eq!(reader.next_frame().await.unwrap(), Some(Frame::Ping));
    assert_eq!(reader.next_frame().await.unwrap(), Some(Frame::Ping));
    assert_eq!(reader.next_frame().await.unwrap(), None);
}

#[tokio::test]
async fn test_pipelining_partial_prefix_after_end_marker() {
    // Test 1..3 byte partial prefix after END_MARKER for POST, HTTP, PING, END_MARKER
    let cases: [(&str, [u8; 4]); 4] = [
        ("POST", POST_PREFIX),
        ("HTTP", HTTP_PREFIX),
        ("PING", PING),
        ("END_MARKER", END_MARKER),
    ];

    for (name, sig) in cases {
        for split in 1..=3 {
            let mut chunk1 = b"BODY_DATA".to_vec();
            chunk1.extend_from_slice(&END_MARKER);
            chunk1.extend_from_slice(&sig[..split]);

            let mut chunk2 = sig[split..].to_vec();
            if sig == POST_PREFIX || sig == HTTP_PREFIX {
                chunk2.extend_from_slice(b" / HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
                chunk2.extend_from_slice(&END_MARKER);
            }

            let mut reader =
                FrameReader::new(ChunkedReader::new(vec![chunk1, chunk2]), MAX_HEADER_BYTES);

            // First message: UnlengthenedOpaque ("BODY_DATA" + END_MARKER)
            let f1 = reader.next_frame().await.unwrap().unwrap();
            let framing1 = match f1 {
                Frame::MessageHeader { framing, .. } => framing,
                other => panic!("{name} split={split}: expected header, got {other:?}"),
            };
            assert_eq!(framing1, BodyFraming::UnlengthenedOpaque);
            let mut out1 = Vec::new();
            reader
                .stream_rest_to(&[], framing1, MAX_BODY_BYTES, &mut out1)
                .await
                .unwrap();
            assert_eq!(
                out1,
                [b"BODY_DATA".as_slice(), &END_MARKER].concat(),
                "{name} split={split}"
            );

            // Second message: must be recognized properly
            let f2 = reader.next_frame().await.unwrap().unwrap();
            if sig == PING {
                assert_eq!(f2, Frame::Ping, "{name} split={split}");
            } else if sig == POST_PREFIX || sig == HTTP_PREFIX {
                assert!(
                    matches!(f2, Frame::MessageHeader { .. }),
                    "{name} split={split}"
                );
            } else {
                // END_MARKER followed by EOF -> UnlengthenedOpaque
                assert!(
                    matches!(
                        f2,
                        Frame::MessageHeader {
                            framing: BodyFraming::UnlengthenedOpaque,
                            ..
                        }
                    ),
                    "{name} split={split}"
                );
            }
        }
    }
}

#[tokio::test]
async fn test_truncated_suffix_1_to_3_bytes_after_end_marker_at_eof() {
    for len in 1..=3 {
        let mut data = b"OPAQUE".to_vec();
        data.extend_from_slice(&END_MARKER);
        data.extend_from_slice(&POST_PREFIX[..len]); // 1..3 bytes of POST then EOF

        let mut reader = FrameReader::new(Cursor::new(data), MAX_HEADER_BYTES);
        let f1 = reader.next_frame().await.unwrap().unwrap();
        let framing = match f1 {
            Frame::MessageHeader { framing, .. } => framing,
            _ => panic!("expected MessageHeader"),
        };
        let mut out = Vec::new();
        reader
            .stream_rest_to(&[], framing, MAX_BODY_BYTES, &mut out)
            .await
            .unwrap();
        assert_eq!(out, [b"OPAQUE".as_slice(), &END_MARKER].concat());

        // Next read sees 1..3 bytes then EOF -> must return UnexpectedEof error
        let err = reader.next_frame().await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }
}

#[tokio::test]
async fn test_content_type_parsing_and_duplicates() {
    // application/xml; note="application/octet-stream" MUST be XmlCandidate!
    let msg1 = b"POST  HTTP/1.1\r\nContent-Type: application/xml; note=\"application/octet-stream\"\r\n\r\n";
    let mut r1 = FrameReader::new(Cursor::new(msg1.to_vec()), MAX_HEADER_BYTES);
    match r1.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => assert_eq!(framing, BodyFraming::XmlCandidate),
        _ => panic!("expected XmlCandidate"),
    }

    // Identical duplicate Content-Type headers -> OK
    let msg2 = b"POST  HTTP/1.1\r\nContent-Type: APPLICATION/XML; charset=utf-8\r\nContent-Type: application/xml\r\n\r\n";
    let mut r2 = FrameReader::new(Cursor::new(msg2.to_vec()), MAX_HEADER_BYTES);
    match r2.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => assert_eq!(framing, BodyFraming::XmlCandidate),
        _ => panic!("expected XmlCandidate"),
    }

    // Conflicting Content-Type headers -> Err(InvalidData)
    let msg3 = b"POST  HTTP/1.1\r\nContent-Type: application/xml\r\nContent-Type: application/octet-stream\r\n\r\n";
    let mut r3 = FrameReader::new(Cursor::new(msg3.to_vec()), MAX_HEADER_BYTES);
    let err = r3.next_frame().await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn test_content_length_parsing_duplicates_and_control_chars() {
    // Content-Length: 0 with non-empty XML body -> XmlCandidate (must validate!)
    let mut msg0 = b"POST  HTTP/1.1\r\nContent-Length: 0\r\nContent-Type: application/xml\r\n\r\n<crs:call name=\"DevDepot_commitObjects\" alias=\"repo\"/>".to_vec();
    msg0.extend_from_slice(&END_MARKER);
    let mut r0 = FrameReader::new(Cursor::new(msg0), MAX_HEADER_BYTES);
    match r0.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => assert_eq!(framing, BodyFraming::XmlCandidate),
        _ => panic!("expected XmlCandidate"),
    }
    let (preamble, outcome) = r0.read_preamble(MAX_PREAMBLE_BYTES).await.unwrap();
    assert!(!preamble.is_empty());
    assert!(matches!(outcome, XmlPreambleOutcome::Complete(_)));

    // Identical numeric duplicates: "01" vs "1", " 1768\t" vs "1768" -> OK
    let msg_dup = b"POST  HTTP/1.1\r\nContent-Length: 01\r\nContent-Length:  1\t\r\nContent-Type: application/octet-stream\r\n\r\n";
    let mut r_dup = FrameReader::new(Cursor::new(msg_dup.to_vec()), MAX_HEADER_BYTES);
    match r_dup.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => assert_eq!(framing, BodyFraming::BinaryLength(1)),
        _ => panic!("expected BinaryLength(1)"),
    }

    // Conflicting Content-Length -> Err(InvalidData)
    let msg_conflict = b"POST  HTTP/1.1\r\nContent-Length: 10\r\nContent-Length: 20\r\nContent-Type: application/octet-stream\r\n\r\n";
    let mut r_conflict = FrameReader::new(Cursor::new(msg_conflict.to_vec()), MAX_HEADER_BYTES);
    assert_eq!(
        r_conflict.next_frame().await.unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );

    // Control chars in Content-Length (\x0c, \x0b) -> Err(InvalidData)
    for bad in [
        b"POST  HTTP/1.1\r\nContent-Length: \x0c1768\x0c\r\n\r\n".as_slice(),
        b"POST  HTTP/1.1\r\nContent-Length: \x0b1768\r\n\r\n".as_slice(),
        b"POST  HTTP/1.1\r\nContent-Length: +10\r\n\r\n".as_slice(),
        b"POST  HTTP/1.1\r\nContent-Length: 10 20\r\n\r\n".as_slice(),
    ] {
        let mut r_bad = FrameReader::new(Cursor::new(bad.to_vec()), MAX_HEADER_BYTES);
        assert_eq!(
            r_bad.next_frame().await.unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    // Binary Content-Length > max_request_body_bytes -> reject & close (InvalidData)
    let msg_over = b"POST  HTTP/1.1\r\nContent-Length: 101\r\nContent-Type: application/octet-stream\r\n\r\n";
    let mut r_over = FrameReader::new(Cursor::new(msg_over.to_vec()), MAX_HEADER_BYTES);
    let framing = match r_over.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => framing,
        _ => panic!("expected MessageHeader"),
    };
    let mut out = Vec::new();
    let err = r_over
        .stream_rest_to(&[], framing, 100, &mut out)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(out.is_empty(), "0 upstream bytes on pre-reject");
}

#[tokio::test]
async fn test_bounded_xml_limits_and_preamble_exhaustion() {
    // 1. 64 KiB preamble exhaustion without <call>
    let mut big_preamble = b"POST  HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n".to_vec();
    big_preamble.extend(std::iter::repeat_n(b' ', 70_000));
    big_preamble.extend_from_slice(b"<crs:call name=\"DevDepot_commitObjects\"/>");
    big_preamble.extend_from_slice(&END_MARKER);
    let mut r = FrameReader::new(Cursor::new(big_preamble), MAX_HEADER_BYTES);
    r.next_frame().await.unwrap().unwrap();
    let err = r.read_preamble(MAX_PREAMBLE_BYTES).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    // 2. Malformed XML in preamble
    assert!(inspect_xml_preamble(b"<crs:call name=\"DevDepot_commitObjects\" bad=<>").is_err());

    // 3. Missing `name` attribute in <call>
    assert!(inspect_xml_preamble(b"<crs:call alias=\"repo\" version=\"8.3.22.2143\"/>").is_err());

    // 4. max_xml_depth = 32 exceeded
    let mut deep_xml = String::from(r#"<crs:call name="DevDepot_commitObjects" alias="r">"#);
    for i in 0..33 {
        deep_xml.push_str(&format!("<n{i}>"));
    }
    for i in (0..33).rev() {
        deep_xml.push_str(&format!("</n{i}>"));
    }
    deep_xml.push_str("</crs:call>");
    assert!(extract_request_context_from_bytes(
        deep_xml.as_bytes(),
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH
    )
    .is_err());

    // 5. Single Text > 64 KiB
    let big_text = format!(
        r#"<crs:call name="DevDepot_commitObjects" alias="r"><params><comment>{}</comment></params></crs:call>"#,
        "A".repeat(MAX_FIELD_BYTES + 1)
    );
    assert!(extract_request_context_from_bytes(
        big_text.as_bytes(),
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH
    )
    .is_err());

    // 6. Single CData > 64 KiB
    let big_cdata = format!(
        r#"<crs:call name="DevDepot_commitObjects" alias="r"><params><comment><![CDATA[{}]]></comment></params></crs:call>"#,
        "B".repeat(MAX_FIELD_BYTES + 1)
    );
    assert!(extract_request_context_from_bytes(
        big_cdata.as_bytes(),
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH
    )
    .is_err());

    // 7. Ignored <unrecognized> > 64 KiB
    let big_unrec = format!(
        r#"<crs:call name="DevDepot_commitObjects" alias="r"><unrecognized>{}</unrecognized></crs:call>"#,
        "C".repeat(MAX_FIELD_BYTES + 1)
    );
    assert!(extract_request_context_from_bytes(
        big_unrec.as_bytes(),
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH
    )
    .is_err());

    // 8. 3 x 32 KiB CDATA in <comment> -> 96 KiB > 64 KiB -> Err
    let cdata_chunk = format!("<![CDATA[{}]]>", "D".repeat(32 * 1024));
    let multi_cdata = format!(
        r#"<crs:call name="DevDepot_commitObjects" alias="r"><params><comment>{}{}{}</comment></params></crs:call>"#,
        cdata_chunk, cdata_chunk, cdata_chunk
    );
    assert!(extract_request_context_from_bytes(
        multi_cdata.as_bytes(),
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH
    )
    .is_err());
}

#[tokio::test]
async fn test_real_dat_fixtures_and_malformed_trailer() {
    // 1. Commit fixture
    let commit_bytes =
        std::fs::read(fixture_path("ДвоичныеДанныеЗапросаКонфигуратораНаПомещениеДанныхВХранилище.dat"))
            .unwrap();
    let xml_start = find_subslice(&commit_bytes, b"<?xml").unwrap();
    let xml_end = find_subslice(&commit_bytes, b"</crs:call>").unwrap() + b"</crs:call>".len();
    let commit_xml = &commit_bytes[xml_start..xml_end];

    let ctx = extract_request_context_from_bytes(commit_xml, MAX_FIELD_BYTES, MAX_XML_DEPTH)
        .expect("commit fixture must parse");
    assert_eq!(
        ctx,
        RequestContext {
            raw_alias: "p_buying_test".to_string(),
            alias: "p_buying_test".to_string(),
            method: "DevDepot_commitObjects".to_string(),
            platform_version: Some("8.3.22.2143".to_string()),
            user: Some("Administrator".to_string()),
            comment: "тестовый комментарий".to_string(),
            old_comment: None,
            config_version: Some("1.497".to_string()),
            label: None,
            label_comment: None,
        }
    );

    // 2. ChangeVersion fixture (has corrupted UTF-8 trailer `66 53 EF BF BD EF BF BD`)
    let change_bytes =
        std::fs::read(fixture_path("ДвоичныеДанныеЗапросаКонфигуратораНаИзменениеВерсииВХранилище.dat"))
            .unwrap();
    assert!(
        change_bytes.ends_with(&[0x66, 0x53, 0xEF, 0xBF, 0xBD, 0xEF, 0xBF, 0xBD]),
        "expected corrupted trailer in changeVersion .dat fixture"
    );

    let xml_start2 = find_subslice(&change_bytes, b"<?xml").unwrap();
    let xml_end2 = find_subslice(&change_bytes, b"</crs:call>").unwrap() + b"</crs:call>".len();
    let change_xml = &change_bytes[xml_start2..xml_end2];

    let ctx2 = extract_request_context_from_bytes(change_xml, MAX_FIELD_BYTES, MAX_XML_DEPTH)
        .expect("changeVersion fixture must parse");
    assert_eq!(
        ctx2,
        RequestContext {
            raw_alias: "test_master".to_string(),
            alias: "test_master".to_string(),
            method: "DevDepot_changeVersion".to_string(),
            platform_version: Some("8.3.22.2143".to_string()),
            user: Some("vrunner".to_string()),
            comment: "Комментарий стал".to_string(),
            old_comment: Some("комментарий был".to_string()),
            config_version: Some("1.2.3.4".to_string()),
            label: Some("Метка новая".to_string()),
            label_comment: Some("Комментарий метки".to_string()),
        }
    );

    // Malformed-frame test using raw change_bytes (corrupted trailer -> UnexpectedEof in stream_rest_to)
    let mut normalized_req = Vec::new();
    // Replace LF with CRLF if needed in header
    let hdr_end = find_subslice(&change_bytes, b"\n\n").or_else(|| find_subslice(&change_bytes, b"\r\n\r\n")).unwrap();
    let raw_hdr = String::from_utf8_lossy(&change_bytes[..hdr_end]).replace("\r\n", "\n").replace('\n', "\r\n");
    normalized_req.extend_from_slice(raw_hdr.as_bytes());
    normalized_req.extend_from_slice(b"\r\n\r\n");
    normalized_req.extend_from_slice(&change_bytes[xml_start2..]);

    let mut fr_bad = FrameReader::new(Cursor::new(normalized_req.clone()), MAX_HEADER_BYTES);
    let framing = match fr_bad.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => framing,
        _ => panic!("expected MessageHeader"),
    };
    let mut out_bad = Vec::new();
    let err = fr_bad
        .stream_rest_to(&[], framing, MAX_BODY_BYTES, &mut out_bad)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);

    // Clean transport fixture (replacing corrupted trailer with END_MARKER)
    let mut clean_req = Vec::new();
    clean_req.extend_from_slice(raw_hdr.as_bytes());
    clean_req.extend_from_slice(b"\r\n\r\n");
    clean_req.extend_from_slice(change_xml);
    clean_req.extend_from_slice(&END_MARKER);

    let mut fr_clean = FrameReader::new(Cursor::new(clean_req), MAX_HEADER_BYTES);
    let framing = match fr_clean.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => framing,
        _ => panic!("expected MessageHeader"),
    };
    let (preamble, outcome) = fr_clean.read_preamble(MAX_PREAMBLE_BYTES).await.unwrap();
    assert_eq!(
        outcome,
        XmlPreambleOutcome::Complete(RequestMetadata {
            raw_alias: "test_master".to_string(),
            alias: "test_master".to_string(),
            method: Some("DevDepot_changeVersion".to_string()),
            platform_version: Some("8.3.22.2143".to_string()),
        })
    );
    let mut out_clean = Vec::new();
    fr_clean
        .stream_rest_to(&preamble, framing, MAX_BODY_BYTES, &mut out_clean)
        .await
        .unwrap();
    assert!(out_clean.ends_with(&END_MARKER));
}

#[test]
fn test_synthetic_xml_mapping_unescape_cdata_and_trim() {
    // 1. DevDepot_commitObjects: call/params/comment overrides call/comment, entities + CDATA + РЎРѕРєСЂР›Рџ trim, <crs:data> skipped in O(1)
    let xml1 = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<crs:call xmlns:crs="http://v8.1c.ru/8.2/crs" alias="My_Repo" version="8.3.25.1257" name="DevDepot_commitObjects">
  <auth user="dev_user"/>
  <comment>  fallback comment  </comment>
  <params>
    <comment>  TASK-1 &amp; &lt;fix&gt; <![CDATA[raw &amp; cdata]]>  &#xA;  </comment>
    <code value="2.0.1"/>
    <data>{}</data>
  </params>
</crs:call>"#,
        "X".repeat(200_000)
    );
    let ctx1 = extract_request_context_from_bytes(xml1.as_bytes(), MAX_FIELD_BYTES, MAX_XML_DEPTH)
        .unwrap();
    assert_eq!(
        ctx1,
        RequestContext {
            raw_alias: "My_Repo".to_string(),
            alias: "my_repo".to_string(),
            method: "DevDepot_commitObjects".to_string(),
            platform_version: Some("8.3.25.1257".to_string()),
            user: Some("dev_user".to_string()),
            comment: "TASK-1 & <fix> raw &amp; cdata".to_string(),
            old_comment: None,
            config_version: Some("2.0.1".to_string()),
            label: None,
            label_comment: None,
        }
    );

    // 2. DevDepot_commitObjects with call/comment fallback and duplicate <comment> (last wins)
    let xml2 = r#"<crs:call alias="R2" name="DevDepot_commitObjects">
  <comment>first</comment>
  <comment>  second  </comment>
</crs:call>"#;
    let ctx2 = extract_request_context_from_bytes(xml2.as_bytes(), MAX_FIELD_BYTES, MAX_XML_DEPTH)
        .unwrap();
    assert_eq!(ctx2.comment, "second");

    // 3. DevDepot_commitObjects with empty <comment/>
    let xml3 = r#"<crs:call alias="R3" name="DevDepot_commitObjects"><params><comment>   </comment></params></crs:call>"#;
    let ctx3 = extract_request_context_from_bytes(xml3.as_bytes(), MAX_FIELD_BYTES, MAX_XML_DEPTH)
        .unwrap();
    assert_eq!(ctx3.comment, "");

    // 4. DevDepot_changeVersion with old/new code/@value, call/comment fallback, untrimmed label
    let xml4 = r#"<crs:call alias="CV_Repo" version="8.3.24.100" name="DevDepot_changeVersion">
  <auth user="release_bot"/>
  <comment>  call-level fallback  </comment>
  <params>
    <oldVersion>
      <info>
        <code value="1.2.3.4"/>
        <comment>  old comment  </comment>
      </info>
    </oldVersion>
    <newVersion>
      <info>
        <code value="1.2.3.5"/>
      </info>
      <label>
        <name value="  Метка  "/>
        <comment>  label comment  </comment>
      </label>
    </newVersion>
  </params>
</crs:call>"#;
    let ctx4 = extract_request_context_from_bytes(xml4.as_bytes(), MAX_FIELD_BYTES, MAX_XML_DEPTH)
        .unwrap();
    assert_eq!(
        ctx4,
        RequestContext {
            raw_alias: "CV_Repo".to_string(),
            alias: "cv_repo".to_string(),
            method: "DevDepot_changeVersion".to_string(),
            platform_version: Some("8.3.24.100".to_string()),
            user: Some("release_bot".to_string()),
            comment: "call-level fallback".to_string(),
            old_comment: Some("old comment".to_string()),
            config_version: Some("1.2.3.5".to_string()),
            label: Some("  Метка  ".to_string()),
            label_comment: Some("label comment".to_string()),
        }
    );
}

#[test]
fn test_golden_call_exception() {
    let err_msg = "Ошибка \"проверки\"\nСтрока 2\r\nСтрока 3";
    let resp: Bytes = build_call_exception(err_msg);

    assert!(resp.ends_with(&END_MARKER));
    let header_end = find_subslice(&resp, b"\r\n\r\n").unwrap();
    let header_str = std::str::from_utf8(&resp[..header_end]).unwrap();
    let body_with_bom = &resp[header_end + 4..resp.len() - 4];

    assert_eq!(&body_with_bom[..3], &[0xEF, 0xBB, 0xBF]);
    let expected_header = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/xml",
        body_with_bom.len()
    );
    assert_eq!(header_str, expected_header);

    let xml_str = std::str::from_utf8(&body_with_bom[3..]).unwrap();
    let open_tag = r#"<?xml version="1.0" encoding="UTF-8"?><crs:call_exception xmlns:crs="http://v8.1c.ru/8.2/crs" clsid="3ccb2518-9616-4445-aaa7-20048fead174">"#;
    let close_tag = "</crs:call_exception>";
    assert!(xml_str.starts_with(open_tag));
    assert!(xml_str.ends_with(close_tag));

    let b64 = &xml_str[open_tag.len()..xml_str.len() - close_tag.len()];
    let inner_bytes = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .unwrap();
    assert_eq!(&inner_bytes[..3], &[0xEF, 0xBB, 0xBF]);
    let inner_str = std::str::from_utf8(&inner_bytes[3..]).unwrap();

    let expected_inner = concat!(
        "{\r\n",
        "{3ccb2518-9616-4445-aaa7-20048fead174,\"Ошибка 'проверки'\r\nСтрока 2\r\nСтрока 3\",\r\n",
        "{00000000-0000-0000-0000-000000000000},\"core83.dll:0x0000000000085BE8 crcore.dll:0x000000000003542A crcore.dll:0x000000000010E48C VCRUNTIME140.dll:0x0000000000001030 VCRUNTIME140.dll:0x00000000000032E8 unknown:0x0000000000000000 crcore.dll:0x00000000000C078F crserver.exe:0x0000000000009399 core83.dll:0x00000000002B256B core83.dll:0x00000000002B259C core83.dll:0x0000000000176F3E ucrtbase.dll:0x0000000000000000 KERNEL32.DLL:0x0000000000000000 unknown:0x0000000000000000 \",\"0000000000000000000000\",00000000-0000-0000-0000-000000000000},4,\r\n",
        "{\"file://С:\\folder\\confstore\",0},\"\"}"
    );
    assert_eq!(inner_str, expected_inner);
}

#[tokio::test]
async fn test_empty_xml_body_returns_none_metadata() {
    let mut msg = b"POST  HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n".to_vec();
    msg.extend_from_slice(&END_MARKER);
    let mut fr = FrameReader::new(Cursor::new(msg), MAX_HEADER_BYTES);
    let framing = match fr.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => framing,
        _ => panic!("expected MessageHeader"),
    };
    assert_eq!(framing, BodyFraming::XmlCandidate);
    let (preamble, outcome) = fr.read_preamble(MAX_PREAMBLE_BYTES).await.unwrap();
    assert!(preamble.is_empty());
    assert_eq!(outcome, XmlPreambleOutcome::Complete(RequestMetadata::default()));
    let mut out = Vec::new();
    let n = fr
        .stream_rest_to(&preamble, framing, MAX_BODY_BYTES, &mut out)
        .await
        .unwrap();
    assert_eq!(n, 4);
    assert_eq!(out, END_MARKER);
}

#[tokio::test]
async fn test_fragmented_hello_exact_chunks() {
    let mut reader = ChunkedReader::new(vec![vec![0x53, 0xF5], vec![0xC6, 0x1A], vec![0x7B]]);
    let mut buf = [0u8; 5];
    reader.read_exact(&mut buf).await.unwrap();
    assert_eq!(buf, HELLO);
}

#[tokio::test]
async fn test_invalid_continuation_after_partial_signature_prefix_is_framing_error() {
    // 66 53 B2 A6 50 4F ("PO") | 58 59 ("XY") -> "POXY" is not POST/HTTP/PING/END_MARKER
    let mut chunk1 = b"BODY".to_vec();
    chunk1.extend_from_slice(&END_MARKER);
    chunk1.extend_from_slice(b"PO");
    let chunk2 = b"XY_REST".to_vec();

    let mut fr = FrameReader::new(ChunkedReader::new(vec![chunk1, chunk2]), MAX_HEADER_BYTES);
    let framing = match fr.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => framing,
        _ => panic!("expected MessageHeader"),
    };
    let mut out = Vec::new();
    fr.stream_rest_to(&[], framing, MAX_BODY_BYTES, &mut out)
        .await
        .unwrap();
    assert_eq!(out, [b"BODY".as_slice(), &END_MARKER].concat());

    let err = fr.next_frame().await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn test_invalid_content_type_syntax_rejected() {
    for bad_ct in [
        "foo",
        "application/",
        "/xml",
        "application/xml/extra",
        "app lication/xml",
    ] {
        let req = format!("POST  HTTP/1.1\r\nContent-Type: {bad_ct}\r\n\r\n");
        let mut fr = FrameReader::new(Cursor::new(req.into_bytes()), MAX_HEADER_BYTES);
        let err = fr.next_frame().await.unwrap_err();
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::InvalidData,
            "expected InvalidData for Content-Type: {bad_ct}"
        );
    }
}

#[tokio::test]
async fn test_preamble_succeeds_when_large_body_arrives_in_same_read() {
    let mut body = b"<crs:call name=\"DevDepot_commitObjects\" alias=\"repo\"><params><data>".to_vec();
    body.extend(std::iter::repeat_n(b'A', 80_000));
    body.extend_from_slice(b"</data></params></crs:call>");
    body.extend_from_slice(&END_MARKER);

    let mut req = b"POST  HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n".to_vec();
    req.extend_from_slice(&body);

    let mut fr = FrameReader::new(Cursor::new(req), MAX_HEADER_BYTES);
    let framing = match fr.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => framing,
        _ => panic!("expected MessageHeader"),
    };
    let (preamble, outcome) = fr.read_preamble(MAX_PREAMBLE_BYTES).await.unwrap();
    assert!(matches!(outcome, XmlPreambleOutcome::Complete(_)));
    let mut out = Vec::new();
    fr.stream_rest_to(&preamble, framing, MAX_BODY_BYTES, &mut out)
        .await
        .unwrap();
    assert_eq!(out, body);
}

#[tokio::test]
async fn test_protocol_io_timeouts_trigger_on_stalled_peer() {
    let (_writer_end, reader_end) = tokio::io::duplex(64);
    let mut fr = FrameReader::new(reader_end, MAX_HEADER_BYTES);
    let err = fr
        .next_frame_with_timeout(std::time::Duration::from_millis(30))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);

    // Stalled stream_rest_to read timeout
    let (mut w2, r2) = tokio::io::duplex(4096);
    w2.write_all(b"POST  HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n<crs:call name=\"Other\"/>")
        .await
        .unwrap();
    let mut fr2 = FrameReader::new(r2, MAX_HEADER_BYTES);
    let framing = match fr2.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => framing,
        _ => panic!("expected MessageHeader"),
    };
    let (preamble, _) = fr2.read_preamble(MAX_PREAMBLE_BYTES).await.unwrap();
    let mut out = Vec::new();
    let err2 = fr2
        .stream_rest_to_with_timeouts(
            &preamble,
            framing,
            MAX_BODY_BYTES,
            &mut out,
            std::time::Duration::from_millis(30),
            std::time::Duration::from_millis(30),
        )
        .await
        .unwrap_err();
    assert_eq!(err2.kind(), std::io::ErrorKind::TimedOut);
}

#[test]
fn test_xml_b02_m02_m01_strict_paths_data_depth_trailing_and_cdata_bracket() {
    // 1. B-02: nested <comment> and <code> outside exact paths must be ignored
    let xml = r#"<crs:call alias="Repo" name="DevDepot_commitObjects">
  <params>
    <extra>
      <comment>spoofed</comment>
      <code value="9.9.9"/>
    </extra>
    <comment>real comment</comment>
    <code value="1.0.0"/>
  </params>
</crs:call>"#;
    let ctx = extract_request_context_from_bytes(xml.as_bytes(), MAX_FIELD_BYTES, MAX_XML_DEPTH)
        .unwrap();
    assert_eq!(ctx.comment, "real comment");
    assert_eq!(ctx.config_version.as_deref(), Some("1.0.0"));

    // 2. B-02: namespaced attribute on <call> does not satisfy `name`
    assert!(inspect_xml_preamble(b"<crs:call ns:name=\"DevDepot_commitObjects\"/>").is_err());

    // 3. M-02: mismatched closing tag inside <data>
    let bad_data = r#"<crs:call name="DevDepot_commitObjects"><params><data><a/></b ></data></params></crs:call>"#;
    let bad_data_2 = r#"<crs:call name="DevDepot_commitObjects"><params><data><a></b></data></params></crs:call>"#;
    assert!(extract_request_context_from_bytes(bad_data.as_bytes(), MAX_FIELD_BYTES, MAX_XML_DEPTH).is_err());
    assert!(extract_request_context_from_bytes(bad_data_2.as_bytes(), MAX_FIELD_BYTES, MAX_XML_DEPTH).is_err());

    // 4. M-02: excess depth inside <data>
    let mut deep_data = String::from(r#"<crs:call name="DevDepot_commitObjects"><params><data>"#);
    for i in 0..32 {
        deep_data.push_str(&format!("<d{i}>"));
    }
    for i in (0..32).rev() {
        deep_data.push_str(&format!("</d{i}>"));
    }
    deep_data.push_str("</data></params></crs:call>");
    assert!(extract_request_context_from_bytes(deep_data.as_bytes(), MAX_FIELD_BYTES, MAX_XML_DEPTH).is_err());

    // 5. M-02: trailing garbage/element after </call>
    let trailing = r#"<crs:call name="DevDepot_commitObjects"/><extra/>"#;
    assert!(extract_request_context_from_bytes(trailing.as_bytes(), MAX_FIELD_BYTES, MAX_XML_DEPTH).is_err());

    // 6. m-01: CDATA ending with literal `]` (`]]]>` -> `]`)
    let cdata_bracket = r#"<crs:call name="DevDepot_commitObjects"><params><comment><![CDATA[abc]]]></comment></params></crs:call>"#;
    let ctx_b = extract_request_context_from_bytes(
        cdata_bracket.as_bytes(),
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH,
    )
    .unwrap();
    assert_eq!(ctx_b.comment, "abc]");

    // 7. B-02: spoofed <comment>/<code> AFTER legitimate <comment>/<code>
    let xml_after = r#"<crs:call alias="Repo" name="DevDepot_commitObjects">
  <params>
    <comment>real comment</comment>
    <code value="1.0.0"/>
    <extra>
      <comment>spoofed after</comment>
      <code value="9.9.9"/>
    </extra>
  </params>
</crs:call>"#;
    let ctx_after = extract_request_context_from_bytes(
        xml_after.as_bytes(),
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH,
    )
    .unwrap();
    assert_eq!(ctx_after.comment, "real comment");
    assert_eq!(ctx_after.config_version.as_deref(), Some("1.0.0"));

    // 8. B-02: mixed qualified and unqualified attributes (namespaced attr does not override unqualified)
    let xml_mixed_attrs =
        br#"<crs:call ns:alias="spoof" alias="RealRepo" ns:name="BadMethod" name="DevDepot_commitObjects"/>"#;
    let meta_mixed = match inspect_xml_preamble(xml_mixed_attrs).unwrap() {
        XmlPreambleOutcome::Complete(m) => m,
        _ => panic!("expected Complete"),
    };
    assert_eq!(meta_mixed.raw_alias, "RealRepo");
    assert_eq!(meta_mixed.method.as_deref(), Some("DevDepot_commitObjects"));

    // 9. M-02: trailing <data>...</data> after </call> and malformed nested attr inside <data>
    let trailing_data = r#"<crs:call name="DevDepot_commitObjects"/><data>abc</data>"#;
    assert!(extract_request_context_from_bytes(
        trailing_data.as_bytes(),
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH
    )
    .is_err());

    let malformed_data_attr =
        r#"<crs:call name="DevDepot_commitObjects"><params><data><item bad=<>/></data></params></crs:call>"#;
    assert!(extract_request_context_from_bytes(
        malformed_data_attr.as_bytes(),
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH
    )
    .is_err());
}

#[tokio::test]
async fn test_fragmented_bang_comment_and_embedded_marker_limit() {
    // M-03: XML comment split immediately after `<!` across TCP chunks
    let mut c1 = b"POST  HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n<?xml version=\"1.0\"?><!".to_vec();
    let mut c2 = b"-- comment --><crs:call name=\"DevDepot_commitObjects\" alias=\"repo\"/>".to_vec();
    c2.extend_from_slice(&END_MARKER);

    let mut fr = FrameReader::new(ChunkedReader::new(vec![c1.clone(), c2]), MAX_HEADER_BYTES);
    fr.next_frame().await.unwrap().unwrap();
    let (_, outcome) = fr.read_preamble(MAX_PREAMBLE_BYTES).await.unwrap();
    assert!(matches!(
        outcome,
        XmlPreambleOutcome::Complete(ref m) if m.method.as_deref() == Some("DevDepot_commitObjects")
    ));
    c1.clear();

    // M-17: embedded END_MARKER in UnlengthenedOpaque must NOT write 4 bytes past max_bytes
    let mut payload = b"AB".to_vec(); // 2 bytes
    payload.extend_from_slice(&END_MARKER); // embedded (followed by "CD"), total 6 bytes before real END_MARKER
    payload.extend_from_slice(b"CD");
    payload.extend_from_slice(&END_MARKER);

    let mut fr2 = FrameReader::new(Cursor::new(payload), MAX_HEADER_BYTES);
    let framing = match fr2.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => framing,
        _ => panic!("expected MessageHeader"),
    };
    let mut out = Vec::new();
    let err = fr2
        .stream_rest_to(&[], framing, 5, &mut out)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(out, b"AB", "must not forward embedded END_MARKER past max_bytes");

    // B-03: stalled writer timeout in stream_rest_to_with_timeouts
    struct NeverWritable;
    impl tokio::io::AsyncWrite for NeverWritable {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Pending
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    let mut req = b"POST  HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n<crs:call name=\"Other\"/>".to_vec();
    req.extend_from_slice(&END_MARKER);
    let mut fr3 = FrameReader::new(Cursor::new(req), MAX_HEADER_BYTES);
    let framing3 = match fr3.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => framing,
        _ => panic!("expected MessageHeader"),
    };
    let (preamble3, _) = fr3.read_preamble(MAX_PREAMBLE_BYTES).await.unwrap();
    let mut sink = NeverWritable;
    let err3 = fr3
        .stream_rest_to_with_timeouts(
            &preamble3,
            framing3,
            MAX_BODY_BYTES,
            &mut sink,
            std::time::Duration::from_millis(200),
            std::time::Duration::from_millis(30),
        )
        .await
        .unwrap_err();
    assert_eq!(err3.kind(), std::io::ErrorKind::TimedOut);
}

#[test]
fn test_m18_and_m13_pre_post_root_cdata_decl_and_redacted_errors() {
    // M-18: pre-root CDATA in inspect_xml_preamble -> Err
    assert!(
        inspect_xml_preamble(b"<![CDATA[noise]]><crs:call name=\"DevDepot_commitObjects\"/>")
            .is_err()
    );

    // M-18: pre-root invalid <!...> declaration -> Err
    assert!(extract_request_context_from_bytes(
        b"<!BAD><crs:call name=\"DevDepot_commitObjects\"/>",
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH
    )
    .is_err());

    // M-18: post-root <!DOCTYPE ...> or <?xml ...?> after </call> -> Err
    assert!(extract_request_context_from_bytes(
        b"<crs:call name=\"DevDepot_commitObjects\"/><!DOCTYPE foo>",
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH
    )
    .is_err());
    assert!(extract_request_context_from_bytes(
        b"<crs:call name=\"DevDepot_commitObjects\"/><?xml version=\"1.0\"?>",
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH
    )
    .is_err());

    // M-18: duplicate <?xml?> in preamble and arbitrary <!...> inside <data> -> Err
    assert!(
        inspect_xml_preamble(b"<?xml version=\"1.0\"?><?xml version=\"1.0\"?><crs:call name=\"DevDepot_commitObjects\"/>")
            .is_err()
    );
    assert!(extract_request_context_from_bytes(
        b"<crs:call name=\"DevDepot_commitObjects\"><params><data><!ENTITY x \"y\"></data></params></crs:call>",
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH
    )
    .is_err());

    // M-13: malformed tag or attr escape inside <data> must not leak raw data in error string
    let secret_bad = r#"<crs:call name="DevDepot_commitObjects"><params><data><secret_tag_name></other_secret></data></params></crs:call>"#;
    let err = extract_request_context_from_bytes(
        secret_bad.as_bytes(),
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH,
    )
    .unwrap_err();
    assert!(!err.contains("secret_tag_name"), "error leaked tag name: {err}");
    assert!(!err.contains("other_secret"), "error leaked tag name: {err}");

    let secret_attr_esc = r#"<crs:call name="DevDepot_commitObjects"><params><data><item a="&secret_entity;"/></data></params></crs:call>"#;
    let err_esc = extract_request_context_from_bytes(
        secret_attr_esc.as_bytes(),
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH,
    )
    .unwrap_err();
    assert!(
        !err_esc.contains("secret_entity"),
        "error leaked attr entity: {err_esc}"
    );

    // Iteration 5 M-18: <?xml?> inside <data>, leading whitespace before <?xml?>, duplicate <?xml?> / <!DOCTYPE>
    assert!(extract_request_context_from_bytes(
        br#"<crs:call name="DevDepot_commitObjects"><params><data><?xml version="1.0"?></data></params></crs:call>"#,
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH
    )
    .is_err());
    assert!(
        inspect_xml_preamble(b"  <?xml version=\"1.0\"?><crs:call name=\"DevDepot_commitObjects\"/>")
            .is_err()
    );
    assert!(extract_request_context_from_bytes(
        b"  <?xml version=\"1.0\"?><crs:call name=\"DevDepot_commitObjects\"/>",
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH
    )
    .is_err());
    assert!(extract_request_context_from_bytes(
        b"<!DOCTYPE a><!DOCTYPE b><crs:call name=\"DevDepot_commitObjects\"/>",
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH
    )
    .is_err());

    // Iteration 6 M-18: <?xml?> missing mandatory version attribute -> Err in both parsers
    assert!(
        inspect_xml_preamble(b"<?xml?><crs:call name=\"DevDepot_commitObjects\"/>").is_err()
    );
    assert!(extract_request_context_from_bytes(
        b"<?xml?><crs:call name=\"DevDepot_commitObjects\"/>",
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH
    )
    .is_err());

    // Iteration 7 M-18: invalid version, duplicate version, and out-of-order XMLDecl attributes -> Err in both parsers
    for bad_decl in [
        b"<?xml version=\"bogus\"?><crs:call name=\"DevDepot_commitObjects\"/>".as_slice(),
        b"<?xml version=\"1.0\" version=\"1.0\"?><crs:call name=\"DevDepot_commitObjects\"/>".as_slice(),
        b"<?xml version=\"1.0\" standalone=\"yes\" encoding=\"UTF-8\"?><crs:call name=\"DevDepot_commitObjects\"/>".as_slice(),
        b"<?XML version=\"1.0\"?><crs:call name=\"DevDepot_commitObjects\"/>".as_slice(),
    ] {
        assert!(inspect_xml_preamble(bad_decl).is_err());
        assert!(extract_request_context_from_bytes(bad_decl, MAX_FIELD_BYTES, MAX_XML_DEPTH).is_err());
    }

    // Iteration 5 m-16: invalid entity in text & trailing element name must not leak
    let err_text_esc = extract_request_context_from_bytes(
        br#"<crs:call name="DevDepot_commitObjects"><params><comment>&secret_text_entity;</comment></params></crs:call>"#,
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH,
    )
    .unwrap_err();
    assert!(!err_text_esc.contains("secret_text_entity"));

    let err_trailing = extract_request_context_from_bytes(
        br#"<crs:call name="DevDepot_commitObjects"/><secret_trailing/>"#,
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH,
    )
    .unwrap_err();
    assert!(!err_trailing.contains("secret_trailing"));
}

#[tokio::test]
async fn test_m07_premature_disconnect_interrupts_quota_wait() {
    // 1 MiB RAM budget, 0 spool budget, long 5s quota wait so only disconnect can return quickly
    let quotas = std::sync::Arc::new(oproxy::proxy::ResourceQuotas::new(
        1024 * 1024,
        0,
        std::time::Duration::from_secs(5),
    ));
    let cancel = tokio_util::sync::CancellationToken::new();
    let _held = quotas.acquire_ram(1024 * 1024, &cancel).await.unwrap();

    let (mut client_w, client_r) = tokio::io::duplex(128 * 1024);
    let mut header_and_body =
        b"POST  HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n<crs:call name=\"DevDepot_commitObjects\" alias=\"r\"><params><data>"
            .to_vec();
    // Send 16 KiB without END_MARKER, then close client prematurely
    header_and_body.extend(std::iter::repeat_n(b'Q', 16 * 1024));
    client_w.write_all(&header_and_body).await.unwrap();
    client_w.shutdown().await.unwrap();

    let mut fr = FrameReader::new(client_r, MAX_HEADER_BYTES);
    let framing = match fr.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => framing,
        _ => panic!("expected MessageHeader"),
    };
    let (preamble, _) = fr.read_preamble(MAX_PREAMBLE_BYTES).await.unwrap();

    let start = std::time::Instant::now();
    let err = fr
        .buffer_body(
            &preamble,
            framing,
            MAX_BODY_BYTES,
            1024 * 1024,
            &std::env::temp_dir(),
            &quotas,
            &cancel,
        )
        .await
        .err()
        .expect("disconnected client must fail quota wait");
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "disconnect did not interrupt quota wait quickly: {:?}",
        start.elapsed()
    );
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn test_m07_exact_64kib_incomplete_eof_over_tcp_peek_interrupts_quota_wait() {
    // exactly 65,536 post-preamble bytes + FIN
    run_incomplete_tcp_eof(0).await;
}

#[tokio::test]
async fn test_m07_healthy_large_upload_over_64kib_succeeds_during_ram_contention() {
    let quotas = std::sync::Arc::new(oproxy::proxy::ResourceQuotas::new(
        1024 * 1024,
        2 * 1024 * 1024,
        std::time::Duration::from_millis(500),
    ));
    let cancel = tokio_util::sync::CancellationToken::new();

    // Hold full 1 MiB RAM quota briefly while >64 KiB (128 KiB) upload streams in
    let held_permit = quotas.acquire_ram(1024 * 1024, &cancel).await.unwrap();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        drop(held_permit);
    });

    let (mut client_w, client_r) = tokio::io::duplex(256 * 1024);
    let header_and_preamble =
        b"POST  HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n<crs:call name=\"DevDepot_commitObjects\" alias=\"r\">";
    client_w.write_all(header_and_preamble).await.unwrap();

    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let mut tail = b"<params><data>".to_vec();
        tail.extend(std::iter::repeat_n(b'Z', 128 * 1024));
        tail.extend_from_slice(b"</data></params></crs:call>");
        tail.extend_from_slice(&END_MARKER);
        client_w.write_all(&tail).await.unwrap();
        client_w.shutdown().await.unwrap();
    });

    let mut fr = FrameReader::new(client_r, MAX_HEADER_BYTES);
    let framing = match fr.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => framing,
        _ => panic!("expected MessageHeader"),
    };
    let (preamble, _) = fr.read_preamble(MAX_PREAMBLE_BYTES).await.unwrap();
    let framed = std::sync::Arc::new(
        fr.buffer_body(
            &preamble,
            framing,
            MAX_BODY_BYTES,
            1024 * 1024,
            &std::env::temp_dir(),
            &quotas,
            &cancel,
        )
        .await
        .expect("healthy >64 KiB upload during RAM contention must succeed"),
    );

    let ctx = oproxy::xml_parser::extract_request_context_cancellable(
        framed,
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH,
        &cancel,
    )
    .await
    .unwrap();
    assert_eq!(ctx.alias, "r");
}

#[tokio::test]
async fn test_m07_healthy_large_upload_over_real_tcp_with_peek() {
    let quotas = std::sync::Arc::new(oproxy::proxy::ResourceQuotas::new(
        1024 * 1024,
        2 * 1024 * 1024,
        std::time::Duration::from_millis(500),
    ));
    let cancel = tokio_util::sync::CancellationToken::new();

    let held_permit = quotas.acquire_ram(1024 * 1024, &cancel).await.unwrap();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        drop(held_permit);
    });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let client_task = tokio::spawn(async move {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(b"POST  HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n<crs:call name=\"DevDepot_commitObjects\" alias=\"tcp_r\">")
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let mut tail = b"<params><data>".to_vec();
        tail.extend(std::iter::repeat_n(b'T', 128 * 1024));
        tail.extend_from_slice(b"</data></params></crs:call>");
        tail.extend_from_slice(&END_MARKER);
        s.write_all(&tail).await.unwrap();
        s.shutdown().await.unwrap();
    });

    let (server_stream, _) = listener.accept().await.unwrap();
    let mut fr = FrameReader::new(server_stream, MAX_HEADER_BYTES).enable_peek();
    let framing = match fr.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => framing,
        _ => panic!("expected MessageHeader"),
    };
    let (preamble, _) = fr.read_preamble(MAX_PREAMBLE_BYTES).await.unwrap();
    let framed = std::sync::Arc::new(
        fr.buffer_body(
            &preamble,
            framing,
            MAX_BODY_BYTES,
            1024 * 1024,
            &std::env::temp_dir(),
            &quotas,
            &cancel,
        )
        .await
        .expect("healthy >64 KiB upload over real TCP with enable_peek must succeed"),
    );

    let ctx = oproxy::xml_parser::extract_request_context_cancellable(
        framed,
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH,
        &cancel,
    )
    .await
    .unwrap();
    assert_eq!(ctx.alias, "tcp_r");
    client_task.await.unwrap();
}

static SPOOL_HOLD_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn test_m14_detached_spool_write_retains_quota_until_completion() {
    use std::sync::Arc;
    let _serial = SPOOL_HOLD_LOCK.lock().await;
    let hold = Arc::new(oproxy::protocol::TestHold::new());
    struct ResetGuard(Arc<oproxy::protocol::TestHold>);
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            self.0.release();
            oproxy::protocol::set_test_spool_write_hold(None);
        }
    }
    let _reset = ResetGuard(Arc::clone(&hold));
    oproxy::protocol::set_test_spool_write_hold(Some(Arc::clone(&hold)));

    // Exactly one 1 KiB spool unit; 0 RAM so buffer_body spills immediately.
    let quotas = Arc::new(oproxy::proxy::ResourceQuotas::new(
        0,
        1024,
        std::time::Duration::from_millis(80),
    ));
    let cancel = tokio_util::sync::CancellationToken::new();

    let mut req = b"POST  HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n<crs:call name=\"DevDepot_commitObjects\" alias=\"r\"><params><data>".to_vec();
    req.extend(std::iter::repeat_n(b'S', 300));
    req.extend_from_slice(b"</data></params></crs:call>");
    req.extend_from_slice(&END_MARKER);

    // Keep the client side open: the reader must never observe EOF.
    let (mut client_w, client_r) = tokio::io::duplex(64 * 1024);
    client_w.write_all(&req).await.unwrap();
    let mut fr = FrameReader::new(client_r, MAX_HEADER_BYTES);
    let framing = match fr.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => framing,
        _ => panic!("expected MessageHeader"),
    };
    let (preamble, _) = fr.read_preamble(MAX_PREAMBLE_BYTES).await.unwrap();

    let cancel_clone = cancel.clone();
    let quotas_clone = Arc::clone(&quotas);
    let temp_dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let task = tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = cancel_clone.cancelled() => Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "cancelled")),
            res = fr.buffer_body(
                &preamble,
                framing,
                MAX_BODY_BYTES,
                0,
                &temp_dir,
                &quotas_clone,
                &cancel_clone,
            ) => res.map(|_| ()),
        }
    });

    // Bounded wait until the blocking worker has entered the hold.
    let mut task = task;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !hold.entered.load(std::sync::atomic::Ordering::Acquire) {
        if task.is_finished() {
            panic!("buffer_body ended before write hold: {:?}", (&mut task).await);
        }
        assert!(std::time::Instant::now() < deadline, "worker never entered TestHold");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(oproxy::protocol::active_spool_write_tasks() > 0);

    // Cancel buffer_body while the blocking write is paused.
    cancel.cancel();
    assert!(task.await.unwrap().is_err());

    // Competing spool reservation must time out while the detached write still owns the quota.
    let fresh_cancel = tokio_util::sync::CancellationToken::new();
    let mut compete_guard = quotas
        .create_spool(&std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")), &fresh_cancel)
        .await
        .unwrap();
    let compete_err = quotas
        .reserve_spool_bytes(&mut compete_guard, 512, &fresh_cancel)
        .await
        .expect_err("competing reservation must be blocked while detached write holds TempSpoolGuard");
    assert_eq!(compete_err.kind(), std::io::ErrorKind::TimedOut);
    assert!(oproxy::protocol::active_spool_write_tasks() > 0);

    // Release: quota must become available once the worker finishes and disposes resources.
    hold.release();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if oproxy::protocol::active_spool_write_tasks() == 0
            && quotas
                .reserve_spool_bytes(&mut compete_guard, 512, &fresh_cancel)
                .await
                .is_ok()
        {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "spool quota never released");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    drop(compete_guard);
    drop(client_w);
}

#[tokio::test]
async fn test_m14_ram_to_disk_migration_retains_ram_and_spool_quota_until_completion() {
    use std::sync::Arc;
    let _serial = SPOOL_HOLD_LOCK.lock().await;
    let hold = Arc::new(oproxy::protocol::TestHold::new());
    struct ResetGuard(Arc<oproxy::protocol::TestHold>);
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            self.0.release();
            oproxy::protocol::set_test_spool_write_hold(None);
        }
    }
    let _reset = ResetGuard(Arc::clone(&hold));

    // One 1 KiB RAM unit and one 1 KiB spool unit; first chunk lives in RAM (non-zero permit),
    // the second chunk exceeds `max_memory_body_bytes` and migrates RAM -> disk.
    let quotas = Arc::new(oproxy::proxy::ResourceQuotas::new(
        1024,
        1024,
        std::time::Duration::from_millis(80),
    ));
    let cancel = tokio_util::sync::CancellationToken::new();
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"));

    let (mut client_w, client_r) = tokio::io::duplex(64 * 1024);
    let mut first = b"POST  HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n<crs:call name=\"DevDepot_commitObjects\" alias=\"r\"><params><data>".to_vec();
    first.extend(std::iter::repeat_n(b'A', 100));
    first.extend(std::iter::repeat_n(b'B', 300));
    first.extend_from_slice(b"</data></params></crs:call>");
    first.extend_from_slice(&END_MARKER);
    client_w.write_all(&first).await.unwrap();

    let mut fr = FrameReader::new(client_r, MAX_HEADER_BYTES);
    let framing = match fr.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => framing,
        _ => panic!("expected MessageHeader"),
    };
    let (preamble, _) = fr.read_preamble(MAX_PREAMBLE_BYTES).await.unwrap();

    oproxy::protocol::set_test_spool_write_hold(Some(Arc::clone(&hold)));
    let cancel_clone = cancel.clone();
    let quotas_clone = Arc::clone(&quotas);
    let tmp_clone = tmp.clone();
    let task = tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = cancel_clone.cancelled() => Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "cancelled")),
            res = fr.buffer_body(
                &preamble,
                framing,
                MAX_BODY_BYTES,
                128,
                &tmp_clone,
                &quotas_clone,
                &cancel_clone,
            ) => res.map(|_| ()),
        }
    });

    let mut task = task;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !hold.entered.load(std::sync::atomic::Ordering::Acquire) {
        if task.is_finished() {
            panic!("buffer_body ended before write hold: {:?}", (&mut task).await);
        }
        assert!(std::time::Instant::now() < deadline, "worker never entered TestHold");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }

    cancel.cancel();
    assert!(task.await.unwrap().is_err());

    // Competing RAM acquisition must fail while the detached migration still owns the RAM permit.
    let fresh = tokio_util::sync::CancellationToken::new();
    let ram_err = match quotas.acquire_ram(512, &fresh).await {
        Ok(_) => panic!("RAM permit must stay owned by detached migration write"),
        Err(e) => e,
    };
    assert_eq!(ram_err.kind(), std::io::ErrorKind::TimedOut);
    // ... and the spool quota too.
    let mut cg = quotas.create_spool(&tmp, &fresh).await.unwrap();
    let spool_err = quotas
        .reserve_spool_bytes(&mut cg, 512, &fresh)
        .await
        .expect_err("spool quota must stay owned by detached migration write");
    assert_eq!(spool_err.kind(), std::io::ErrorKind::TimedOut);

    hold.release();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut ram_ok = None;
    loop {
        if oproxy::protocol::active_spool_write_tasks() == 0 {
            if ram_ok.is_none() {
                ram_ok = quotas.acquire_ram(512, &fresh).await.ok();
            }
            if ram_ok.is_some() && quotas.reserve_spool_bytes(&mut cg, 512, &fresh).await.is_ok() {
                break;
            }
        }
        assert!(std::time::Instant::now() < deadline, "quota never released");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    drop(client_w);
}
const M07_SLACK_SATURATION_EXTRA: usize = 1024 * 1024; // 64 KiB read-ahead + 1 MiB slack = 1,114,112

/// Drives an incomplete upload (`65,536 + extra` post-preamble bytes + FIN) over real TCP with
/// `enable_peek`. RAM budget is fully held and spool budget is a single 1 KiB unit, so the quota
/// wait can only end by EOF detection, timeout or cancellation. `spill_only` forces the pending
/// wait into `reserve_spool_bytes` (observable via `pending_spool_reserve_count`).
/// With `cancel_when_saturated`, cancellation is issued only after the client finished writing all
/// bytes (the server drained everything it could) and the spool reservation is pending.
async fn tcp_incomplete_upload_outcome(
    extra: usize,
    quota_wait: std::time::Duration,
    cancel_when_saturated: bool,
) -> (std::io::ErrorKind, std::time::Duration) {
    let _serial = SPOOL_HOLD_LOCK.lock().await;
    let quotas = std::sync::Arc::new(oproxy::proxy::ResourceQuotas::new(
        1024 * 1024,
        1024,
        quota_wait,
    ));
    let cancel = tokio_util::sync::CancellationToken::new();
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    // Hold the ENTIRE RAM and spool budgets with live guards so every reservation blocks.
    let _held = quotas.acquire_ram(1024 * 1024, &cancel).await.unwrap();
    let mut _spool_held = quotas.create_spool(&tmp, &cancel).await.unwrap();
    quotas
        .reserve_spool_bytes(&mut _spool_held, 1024, &cancel)
        .await
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let client_task = tokio::spawn(async move {
        let mut s = tokio::net::TcpStream::connect(addr).await?;
        let mut payload =
            b"POST  HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n<crs:call name=\"DevDepot_commitObjects\" alias=\"r\"><params><data>"
                .to_vec();
        payload.extend(std::iter::repeat_n(b'Q', 64 * 1024 + extra - 14));
        s.write_all(&payload).await?;
        s.shutdown().await?;
        let _ = done_tx.send(());
        Ok::<(), std::io::Error>(())
    });
    let setup = async {
        let (server_stream, _) = listener.accept().await.unwrap();
        let mut fr = FrameReader::new(server_stream, MAX_HEADER_BYTES).enable_peek();
        let framing = match fr.next_frame().await.unwrap().unwrap() {
            Frame::MessageHeader { framing, .. } => framing,
            _ => panic!("expected MessageHeader"),
        };
        let (preamble, _) = fr.read_preamble(MAX_PREAMBLE_BYTES).await.unwrap();
        (fr, framing, preamble)
    };
    let (mut fr, framing, preamble) = tokio::time::timeout(std::time::Duration::from_secs(10), setup)
        .await
        .expect("accept / header / preamble timed out (client failure?)");
    let base_saturated = oproxy::protocol::test_quota_wait_saturated_count();
    if cancel_when_saturated {
        let c = cancel.clone();
        tokio::spawn(async move {
            // Deterministic: wait until the receiver drained read-ahead + slack and entered the
            // saturated 5 ms peek loop, and the client has finished writing everything.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            while oproxy::protocol::test_quota_wait_saturated_count() <= base_saturated {
                assert!(std::time::Instant::now() < deadline, "receiver never saturated");
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            done_rx.await.expect("client never finished writing");
            c.cancel();
        });
    }
    let start = std::time::Instant::now();
    let max_memory = if cancel_when_saturated { 0 } else { 1024 * 1024 };
    let err = fr
        .buffer_body(
            &preamble,
            framing,
            MAX_BODY_BYTES,
            max_memory,
            &tmp,
            &quotas,
            &cancel,
        )
        .await
        .err()
        .expect("incomplete upload must fail");
    let elapsed = start.elapsed();
    tokio::time::timeout(std::time::Duration::from_secs(10), client_task)
        .await
        .expect("client task timed out")
        .expect("client task panicked")
        .expect("client write/shutdown failed");
    drop(fr);
    (err.kind(), elapsed)
}

#[tokio::test]
async fn test_m07_slack_saturation_boundary_over_tcp_peek() {
    // Exactly saturated (1,114,112 bytes): all data consumed, FIN observable -> EOF, not a timeout.
    let (kind, took) = tcp_incomplete_upload_outcome(
        M07_SLACK_SATURATION_EXTRA,
        std::time::Duration::from_secs(5),
        false,
    )
    .await;
    assert_eq!(kind, std::io::ErrorKind::UnexpectedEof);
    assert!(took < std::time::Duration::from_secs(4), "{took:?}");

    // Saturation + 1 byte: one unread byte masks the FIN. Documented bounded fallback: RAM wait
    // times out (300 ms), spills, then the spool reservation times out (300 ms) -> TimedOut.
    let quota_wait = std::time::Duration::from_millis(300);
    let (kind, took) =
        tcp_incomplete_upload_outcome(M07_SLACK_SATURATION_EXTRA + 1, quota_wait, false).await;
    assert_eq!(kind, std::io::ErrorKind::TimedOut);
    assert!(
        took >= quota_wait * 2,
        "expected sequential RAM + spool waits (>= 2 x quota_wait): {took:?}"
    );
    assert!(took < quota_wait * 2 + std::time::Duration::from_secs(3), "unbounded: {took:?}");
}

#[tokio::test]
async fn test_m07_slack_saturation_plus_one_is_cancellable() {
    // 30 s quota wait: only the (post-saturation) cancellation can end this quickly.
    let (kind, took) = tcp_incomplete_upload_outcome(
        M07_SLACK_SATURATION_EXTRA + 1,
        std::time::Duration::from_secs(30),
        true,
    )
    .await;
    assert_eq!(kind, std::io::ErrorKind::Interrupted);
    assert!(took < std::time::Duration::from_secs(10), "{took:?}");
}
#[tokio::test]
async fn test_m07_completed_frame_beyond_slack_with_half_close_succeeds() {
    let _serial = SPOOL_HOLD_LOCK.lock().await;
    let quotas = std::sync::Arc::new(oproxy::proxy::ResourceQuotas::new(
        1024 * 1024,
        4 * 1024 * 1024,
        std::time::Duration::from_secs(2),
    ));
    let cancel = tokio_util::sync::CancellationToken::new();
    let held = quotas.acquire_ram(1024 * 1024, &cancel).await.unwrap();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        drop(held);
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client_task = tokio::spawn(async move {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut payload =
            b"POST  HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n<crs:call name=\"DevDepot_commitObjects\" alias=\"big\"><params><data>"
                .to_vec();
        payload.extend(std::iter::repeat_n(b'Z', 64 * 1024 + M07_SLACK_SATURATION_EXTRA + 1));
        payload.extend_from_slice(b"</data></params></crs:call>");
        payload.extend_from_slice(&END_MARKER);
        s.write_all(&payload).await.unwrap();
        s.shutdown().await.unwrap();
    });
    let (server_stream, _) = listener.accept().await.unwrap();
    let mut fr = FrameReader::new(server_stream, MAX_HEADER_BYTES).enable_peek();
    let framing = match fr.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => framing,
        _ => panic!("expected MessageHeader"),
    };
    let (preamble, _) = fr.read_preamble(MAX_PREAMBLE_BYTES).await.unwrap();
    let framed = fr
        .buffer_body(
            &preamble,
            framing,
            MAX_BODY_BYTES,
            4 * 1024 * 1024,
            &std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")),
            &quotas,
            &cancel,
        )
        .await
        .expect("completed frame + half-close beyond slack must succeed");
    drop(framed);
    client_task.await.unwrap();
}

#[tokio::test]
async fn test_m14_cancel_during_subsequent_spool_reservation_releases_quota() {
    use std::sync::Arc;
    let _serial = SPOOL_HOLD_LOCK.lock().await;
    // One 1 KiB spool unit, no RAM: first 600-byte chunk spills and reserves the unit;
    // the second chunk needs a further unit and blocks in `reserve_spool_bytes`.
    let quotas = Arc::new(oproxy::proxy::ResourceQuotas::new(
        0,
        1024,
        std::time::Duration::from_secs(30),
    ));
    let cancel = tokio_util::sync::CancellationToken::new();
    let tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let (mut client_w, client_r) = tokio::io::duplex(64 * 1024);
    let mut first = b"POST  HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n<crs:call name=\"DevDepot_commitObjects\" alias=\"r\"><params><data>".to_vec();
    first.extend(std::iter::repeat_n(b'A', 600));
    client_w.write_all(&first).await.unwrap();
    let mut fr = FrameReader::new(client_r, MAX_HEADER_BYTES);
    let framing = match fr.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => framing,
        _ => panic!("expected MessageHeader"),
    };
    let (preamble, _) = fr.read_preamble(MAX_PREAMBLE_BYTES).await.unwrap();
    // Hold the first write in flight so the second chunk is sent only after the first reached
    // write_spool_blocking (explicit sync instead of a fixed sleep).
    let hold = Arc::new(oproxy::protocol::TestHold::new());
    struct HoldReset(Arc<oproxy::protocol::TestHold>);
    impl Drop for HoldReset {
        fn drop(&mut self) {
            self.0.release();
            oproxy::protocol::set_test_spool_write_hold(None);
        }
    }
    let _hold_reset = HoldReset(Arc::clone(&hold));
    oproxy::protocol::set_test_spool_write_hold(Some(Arc::clone(&hold)));
    let (c2, q2, t2) = (cancel.clone(), Arc::clone(&quotas), tmp.clone());
    let base_pending = oproxy::proxy::pending_spool_reserve_count();
    let task = tokio::spawn(async move {
        fr.buffer_body(&preamble, framing, MAX_BODY_BYTES, 0, &t2, &q2, &c2)
            .await
            .map(|_| ())
    });
    let mut task = task;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !hold.entered.load(std::sync::atomic::Ordering::Acquire) {
        if task.is_finished() {
            panic!("buffer_body ended before first write: {:?}", (&mut task).await);
        }
        assert!(std::time::Instant::now() < deadline, "first write never entered hold");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    client_w.write_all(&[b'B'; 600]).await.unwrap();
    hold.release();
    while oproxy::proxy::pending_spool_reserve_count() <= base_pending {
        if task.is_finished() {
            panic!("buffer_body ended before pending reservation: {:?}", (&mut task).await);
        }
        assert!(std::time::Instant::now() < deadline, "second reservation never pending");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    cancel.cancel();
    let err = task
        .await
        .expect("buffer_body task panicked")
        .expect_err("cancelled while reserving");
    assert_eq!(err.kind(), std::io::ErrorKind::Interrupted);

    let fresh = tokio_util::sync::CancellationToken::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if oproxy::protocol::active_spool_write_tasks() == 0 {
            let mut g = quotas.create_spool(&tmp, &fresh).await.unwrap();
            if quotas.reserve_spool_bytes(&mut g, 1024, &fresh).await.is_ok() {
                break;
            }
        }
        assert!(std::time::Instant::now() < deadline, "spool quota not released after cancel");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    drop(client_w);
}
#[test]
fn test_m18_preamble_rejects_case_insensitive_xml_pi_target() {
    for pi in ["<?XML version=\"1.0\"?>", "<?xMl version=\"1.0\"?>", "<?Xml?>", "<?XML ?>"] {
        let doc = format!("{pi}<crs:call name=\"DevDepot_commitObjects\"/>");
        assert!(
            inspect_xml_preamble(doc.as_bytes()).is_err(),
            "preamble must reject {pi}"
        );
        let doc2 = format!("{pi}<crs:call name=\"OtherMethod\" version=\"8.3.22.1\"/>");
        assert!(inspect_xml_preamble(doc2.as_bytes()).is_err(), "{pi}");
    }
    // Unrelated PIs that merely start with "xml" and a name char remain allowed.
    assert!(inspect_xml_preamble(b"<?xml-stylesheet href=\"a\"?><crs:call name=\"M\"/>").is_ok());
}

async fn run_incomplete_tcp_eof(extra: usize) {
    let quotas = std::sync::Arc::new(oproxy::proxy::ResourceQuotas::new(
        1024 * 1024,
        0,
        std::time::Duration::from_secs(5),
    ));
    let cancel = tokio_util::sync::CancellationToken::new();
    let _held = quotas.acquire_ram(1024 * 1024, &cancel).await.unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client_task = tokio::spawn(async move {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut payload =
            b"POST  HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n<crs:call name=\"DevDepot_commitObjects\" alias=\"r\"><params><data>"
                .to_vec();
        // post-preamble bytes = 14-byte <params><data> prefix + Q's = 65,536 + extra
        payload.extend(std::iter::repeat_n(b'Q', 64 * 1024 + extra - 14));
        s.write_all(&payload).await.unwrap();
        s.shutdown().await.unwrap();
    });

    let (server_stream, _) = listener.accept().await.unwrap();
    let mut fr = FrameReader::new(server_stream, MAX_HEADER_BYTES).enable_peek();
    let framing = match fr.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => framing,
        _ => panic!("expected MessageHeader"),
    };
    let (preamble, _) = fr.read_preamble(MAX_PREAMBLE_BYTES).await.unwrap();
    let start = std::time::Instant::now();
    let err = fr
        .buffer_body(
            &preamble,
            framing,
            MAX_BODY_BYTES,
            1024 * 1024,
            &std::env::temp_dir(),
            &quotas,
            &cancel,
        )
        .await
        .err()
        .expect("incomplete upload + FIN must fail quota wait");
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "extra={extra}: EOF not detected quickly: {:?}",
        start.elapsed()
    );
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    client_task.await.unwrap();
}

#[tokio::test]
async fn test_m07_65537_byte_incomplete_upload_with_fin_over_tcp_peek() {
    // 65,537; 73,729 (old 72 KiB slack boundary + 1); 8 KiB; 128 KiB past the 64 KiB read-ahead
    for extra in [1usize, 8193, 8200, 64 * 1024, 128 * 1024] {
        run_incomplete_tcp_eof(extra).await;
    }
}
#[tokio::test]
async fn test_m07_buffer_body_allows_half_close_after_complete_frame_within_read_ahead() {
    // 1 MiB RAM budget (1 quantum), 2 MiB spool budget
    let quotas = std::sync::Arc::new(oproxy::proxy::ResourceQuotas::new(
        1024 * 1024,
        2 * 1024 * 1024,
        std::time::Duration::from_millis(500),
    ));
    let cancel = tokio_util::sync::CancellationToken::new();

    // Hold the ENTIRE 1 MiB RAM quota so buffer_body genuinely blocks waiting on RAM quota
    let held_permit = quotas.acquire_ram(1024 * 1024, &cancel).await.unwrap();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        drop(held_permit);
    });

    // Build a 32 KiB XML request and stream it over DuplexStream, finishing with END_MARKER + half-close (EOF)
    // while buffer_body is blocked waiting for RAM quota.
    let (mut client_w, client_r) = tokio::io::duplex(128 * 1024);
    let header_and_preamble =
        b"POST  HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n<crs:call name=\"DevDepot_commitObjects\" alias=\"r\">";
    client_w.write_all(header_and_preamble).await.unwrap();

    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let mut tail = b"<params><data>".to_vec();
        tail.extend(std::iter::repeat_n(b'Z', 32 * 1024));
        tail.extend_from_slice(b"</data></params></crs:call>");
        tail.extend_from_slice(&END_MARKER);
        client_w.write_all(&tail).await.unwrap();
        client_w.shutdown().await.unwrap();
    });

    let mut fr = FrameReader::new(client_r, MAX_HEADER_BYTES);
    let framing = match fr.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => framing,
        _ => panic!("expected MessageHeader"),
    };
    let (preamble, _) = fr.read_preamble(MAX_PREAMBLE_BYTES).await.unwrap();
    let temp_dir = std::env::temp_dir();
    let framed = std::sync::Arc::new(
        fr.buffer_body(
            &preamble,
            framing,
            MAX_BODY_BYTES,
            1024 * 1024,
            &temp_dir,
            &quotas,
            &cancel,
        )
        .await
        .expect("complete frame + half-close during quota wait must succeed"),
    );

    let ctx = oproxy::xml_parser::extract_request_context_cancellable(
        framed,
        MAX_FIELD_BYTES,
        MAX_XML_DEPTH,
        &cancel,
    )
    .await
    .unwrap();
    assert_eq!(ctx.alias, "r");
}

#[tokio::test]
async fn test_echo_probe_20_byte_frame_fragmented_and_pipelined() {
    let probe: [u8; 20] = [
        0x22, 0x48, 0x55, 0xB5, 0xD2, 0x72, 0x90, 0x63, 0x1E, 0x93, 0xE4, 0x47, 0x91, 0x7E, 0x20,
        0x84, 0x20, 0x7E, 0x91, 0xFA,
    ];

    // 1. Fragmented 1-byte reads without END_MARKER
    let chunks_1b: Vec<Vec<u8>> = probe.iter().map(|&b| vec![b]).collect();
    let mut fr = FrameReader::new(ChunkedReader::new(chunks_1b), MAX_HEADER_BYTES);
    assert_eq!(fr.next_frame().await.unwrap(), Some(Frame::EchoProbe(probe)));
    assert_eq!(fr.next_frame().await.unwrap(), None);

    // 2. Truncated <20 bytes at EOF -> UnexpectedEof
    let mut fr_trunc = FrameReader::new(std::io::Cursor::new(&probe[..12]), MAX_HEADER_BYTES);
    let err = fr_trunc.next_frame().await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);

    // 3. Pipelined UnlengthenedOpaque + END_MARKER + partial EchoProbe prefix
    let mut wire = Vec::new();
    wire.extend_from_slice(b"\x01\x02opaque");
    wire.extend_from_slice(&END_MARKER);
    wire.extend_from_slice(&probe);

    let chunks_12b: Vec<Vec<u8>> = wire.chunks(12).map(|c| c.to_vec()).collect();
    let mut fr_pipe = FrameReader::new(ChunkedReader::new(chunks_12b), MAX_HEADER_BYTES);
    let framing = match fr_pipe.next_frame().await.unwrap().unwrap() {
        Frame::MessageHeader { framing, .. } => framing,
        other => panic!("expected MessageHeader, got {other:?}"),
    };
    let mut out = Vec::new();
    fr_pipe
        .stream_rest_to(&[], framing, MAX_BODY_BYTES, &mut out)
        .await
        .unwrap();
    assert_eq!(&out, b"\x01\x02opaque\x66\x53\xB2\xA6");
    assert_eq!(
        fr_pipe.next_frame().await.unwrap(),
        Some(Frame::EchoProbe(probe))
    );

    // 4. Control frame (23 49 56 B6 + u32_be length = 32)
    let mut ctrl = vec![0u8; 32];
    ctrl[..4].copy_from_slice(&[0x23, 0x49, 0x56, 0xB6]);
    ctrl[4..8].copy_from_slice(&32u32.to_be_bytes());
    let mut fr_ctrl = FrameReader::new(std::io::Cursor::new(ctrl.clone()), MAX_HEADER_BYTES);
    assert_eq!(
        fr_ctrl.next_frame().await.unwrap(),
        Some(Frame::Control(bytes::Bytes::from(ctrl)))
    );
    assert_eq!(fr_ctrl.next_frame().await.unwrap(), None);
}
