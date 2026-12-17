use crate::protocol::FramedBody;
use crate::types::{RequestContext, RequestMetadata};
use quick_xml::errors::SyntaxError;
use quick_xml::events::{BytesStart, BytesText, Event};
use quick_xml::Reader;
use std::io::{BufRead, BufReader, Cursor, Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tokio_util::sync::CancellationToken;

static ACTIVE_PARSER_TASKS: AtomicUsize = AtomicUsize::new(0);
static TEST_PARSER_HOLD: OnceLock<Mutex<Option<Arc<crate::protocol::TestHold>>>> = OnceLock::new();

/// Bounded `TestHold` hook for deterministic SCM cleanup deadline verification
/// (replaces the former unbounded `Barrier`; `hold.entered` acks parser entry).
#[doc(hidden)]
pub fn set_test_parser_hold(hold: Option<Arc<crate::protocol::TestHold>>) {
    let lock = TEST_PARSER_HOLD.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = lock.lock() {
        *guard = hold;
    }
}

/// Returns the number of currently running blocking XML parser tasks (including detached cancelled ones).
pub fn active_parser_tasks() -> usize {
    ACTIVE_PARSER_TASKS.load(Ordering::Acquire)
}

struct ParserTaskGuard;

impl Drop for ParserTaskGuard {
    fn drop(&mut self) {
        ACTIVE_PARSER_TASKS.fetch_sub(1, Ordering::Release);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlPreambleOutcome {
    Complete(RequestMetadata),
    NeedMoreBytes,
}

fn local_name(name: &[u8]) -> &[u8] {
    match name.iter().rposition(|&b| b == b':') {
        Some(idx) => &name[idx + 1..],
        None => name,
    }
}

fn strip_utf8_bom(buf: &[u8]) -> &[u8] {
    if buf.starts_with(&[0xEF, 0xBB, 0xBF]) {
        &buf[3..]
    } else {
        buf
    }
}

fn skip_xml_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            s = &s[1..];
        } else {
            break;
        }
    }
    s
}

fn validate_xml_decl_body(body: &[u8]) -> Result<(), String> {
    // `body` is the content between `<?` and `?>`, starting with `xml` (case-sensitive in XML 1.0).
    if !body.starts_with(b"xml") {
        return Err("invalid <?xml?> declaration".to_string());
    }
    let mut rest = &body[3..];
    if rest.is_empty() || !matches!(rest[0], b' ' | b'\t' | b'\r' | b'\n') {
        return Err("missing whitespace or version in <?xml?> declaration".to_string());
    }

    let mut stage = 0u8; // 0 = expect version, 1 = expect encoding|standalone|end, 2 = expect standalone|end, 3 = expect end
    loop {
        let before_len = rest.len();
        rest = skip_xml_ws(rest);
        if rest.is_empty() {
            break;
        }
        if stage > 0 && rest.len() == before_len {
            return Err("missing whitespace between <?xml?> attributes".to_string());
        }
        let Some(eq_pos) = rest.iter().position(|&b| b == b'=') else {
            return Err("malformed attribute in <?xml?> declaration".to_string());
        };
        let key = &rest[..eq_pos];
        let key_trimmed = key
            .iter()
            .rposition(|&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .map_or(&[][..], |idx| &key[..=idx]);
        rest = skip_xml_ws(&rest[eq_pos + 1..]);
        let Some(&quote) = rest.first().filter(|&&b| b == b'"' || b == b'\'') else {
            return Err("unquoted attribute in <?xml?> declaration".to_string());
        };
        rest = &rest[1..];
        let Some(end_q) = rest.iter().position(|&b| b == quote) else {
            return Err("unclosed attribute quote in <?xml?> declaration".to_string());
        };
        let val = &rest[..end_q];
        rest = &rest[end_q + 1..];

        match key_trimmed {
            b"version" if stage == 0 => {
                // Must match ^1\.[0-9]+$
                if !val.starts_with(b"1.") || val.len() < 3 || !val[2..].iter().all(|b| b.is_ascii_digit()) {
                    return Err("invalid version in <?xml?> declaration".to_string());
                }
                stage = 1;
            }
            b"encoding" if stage == 1 => {
                if val.is_empty()
                    || !val[0].is_ascii_alphabetic()
                    || !val[1..].iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                {
                    return Err("invalid encoding in <?xml?> declaration".to_string());
                }
                stage = 2;
            }
            b"standalone" if stage == 1 || stage == 2 => {
                if val != b"yes" && val != b"no" {
                    return Err("invalid standalone in <?xml?> declaration".to_string());
                }
                stage = 3;
            }
            _ => {
                return Err("unexpected, duplicate, or out-of-order attribute in <?xml?> declaration".to_string());
            }
        }
    }

    if stage == 0 {
        return Err("missing version in <?xml?> declaration".to_string());
    }
    Ok(())
}

fn is_incomplete_bang_at_eof(input: &[u8]) -> bool {
    if let Some(pos) = input.windows(2).rposition(|w| w == b"<!") {
        let tail = &input[pos..];
        if !tail.contains(&b'>') {
            return b"<!--".starts_with(tail)
                || b"<![CDATA[".starts_with(tail)
                || b"<!DOCTYPE".starts_with(tail);
        }
    }
    false
}

fn is_eof_syntax_error(err: &quick_xml::Error) -> bool {
    matches!(
        err,
        quick_xml::Error::Syntax(
            SyntaxError::UnclosedTag
                | SyntaxError::UnclosedPIOrXmlDecl
                | SyntaxError::UnclosedComment
                | SyntaxError::UnclosedDoctype
                | SyntaxError::UnclosedCData
        )
    )
}

/// Parses attributes of a start/empty tag using exact (unstripped) attribute names and rejects duplicates.
fn parse_attrs(e: &BytesStart<'_>) -> Result<Vec<(String, String)>, String> {
    let mut attrs: Vec<(String, String)> = Vec::new();
    for attr_res in e.attributes() {
        let attr = attr_res.map_err(|_| "malformed XML attribute".to_string())?;
        let key = std::str::from_utf8(attr.key.as_ref())
            .map_err(|_| "invalid UTF-8 in XML attribute key".to_string())?
            .to_string();
        if attrs.iter().any(|(k, _)| k == &key) {
            return Err("duplicate XML attribute".to_string());
        }
        let val = attr
            .unescape_value()
            .map_err(|_| "invalid XML attribute escape".to_string())?
            .into_owned();
        attrs.push((key, val));
    }
    Ok(attrs)
}

fn get_attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn extract_call_metadata(attrs: &[(String, String)]) -> Result<RequestMetadata, String> {
    let raw_alias = get_attr(attrs, "alias").unwrap_or("").to_string();
    let method_name = get_attr(attrs, "name")
        .ok_or_else(|| "missing required 'name' attribute on <call>".to_string())?
        .to_string();
    let platform_version = get_attr(attrs, "version").map(|s| s.to_string());
    Ok(RequestMetadata {
        alias: RequestContext::normalize_alias(&raw_alias),
        raw_alias,
        method: Some(method_name),
        platform_version,
    })
}

pub fn inspect_xml_preamble(buf: &[u8]) -> Result<XmlPreambleOutcome, String> {
    if buf.len() < 3 && [0xEF, 0xBB, 0xBF].starts_with(buf) {
        return Ok(XmlPreambleOutcome::NeedMoreBytes);
    }
    let input = strip_utf8_bom(buf);
    if input.is_empty() {
        return Ok(XmlPreambleOutcome::NeedMoreBytes);
    }

    let mut reader = Reader::from_reader(input);
    reader.config_mut().trim_text(false);
    let mut event_buf = Vec::new();
    let mut seen_decl = false;
    let mut seen_doctype = false;
    let mut seen_pre_root_other = false;

    loop {
        event_buf.clear();
        match reader.read_event_into(&mut event_buf) {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                if local_name(e.name().as_ref()) == b"call" {
                    let attrs = parse_attrs(&e)?;
                    let meta = extract_call_metadata(&attrs)?;
                    return Ok(XmlPreambleOutcome::Complete(meta));
                }
                return Err("unexpected root XML element before <call>".to_string());
            }
            Ok(Event::Text(t)) => {
                let s = std::str::from_utf8(t.as_ref())
                    .map_err(|_| "invalid UTF-8 in preamble".to_string())?;
                if !s.trim().is_empty() {
                    return Err("unexpected non-whitespace text before <call>".to_string());
                }
                seen_pre_root_other = true;
            }
            Ok(Event::CData(_)) => {
                return Err("unexpected CDATA before <call>".to_string());
            }
            Ok(Event::Decl(decl)) => {
                if seen_decl || seen_doctype || seen_pre_root_other {
                    return Err("misplaced or duplicate <?xml?> declaration".to_string());
                }
                validate_xml_decl_body(decl.as_ref())?;
                seen_decl = true;
            }
            Ok(Event::DocType(_)) => {
                if seen_doctype {
                    return Err("duplicate <!DOCTYPE> declaration".to_string());
                }
                seen_doctype = true;
            }
            Ok(Event::Comment(_)) => {
                seen_pre_root_other = true;
            }
            Ok(Event::PI(pi)) => {
                let raw: &[u8] = pi.as_ref();
                if raw.len() >= 3
                    && raw[..3].eq_ignore_ascii_case(b"xml")
                    && raw
                        .get(3)
                        .is_none_or(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
                {
                    return Err(
                        "invalid <?xml?> declaration (lowercase 'xml' required)".to_string(),
                    );
                }
                seen_pre_root_other = true;
            }
            Ok(Event::Eof) => return Ok(XmlPreambleOutcome::NeedMoreBytes),
            Ok(_) => return Err("unexpected XML event before <call>".to_string()),
            Err(e) if is_eof_syntax_error(&e) => return Ok(XmlPreambleOutcome::NeedMoreBytes),
            Err(quick_xml::Error::Syntax(SyntaxError::InvalidBangMarkup))
                if is_incomplete_bang_at_eof(input) =>
            {
                return Ok(XmlPreambleOutcome::NeedMoreBytes);
            }
            Err(_) => return Err("malformed XML in preamble".to_string()),
        }
    }
}

pub fn extract_request_context(
    body: &FramedBody,
    max_field_bytes: usize,
    max_depth: usize,
) -> Result<RequestContext, String> {
    match body {
        FramedBody::InMemory { data, .. } => {
            extract_request_context_from_bytes(data.as_ref(), max_field_bytes, max_depth)
        }
        FramedBody::Spilled { guard, len } => {
            let mut file = guard
                .file
                .as_file()
                .try_clone()
                .map_err(|e| format!("failed to clone spool file handle: {e}"))?;
            file.seek(SeekFrom::Start(0))
                .map_err(|e| format!("failed to seek spool file: {e}"))?;
            let reader = BufReader::with_capacity(8192, file.take(*len));
            extract_request_context_from_reader(reader, max_field_bytes, max_depth, None)
        }
    }
}

/// Non-blocking async wrapper for `extract_request_context` running on `tokio::task::spawn_blocking`.
pub async fn extract_request_context_async(
    body: Arc<FramedBody>,
    max_field_bytes: usize,
    max_depth: usize,
) -> Result<RequestContext, String> {
    let dummy_cancel = CancellationToken::new();
    extract_request_context_cancellable(body, max_field_bytes, max_depth, &dummy_cancel).await
}

/// Cancellation-aware async wrapper for `extract_request_context` running on `tokio::task::spawn_blocking`.
/// Holds `Arc<FramedBody>` inside the blocking task so quota permits and spool handles stay alive
/// until the parser actually exits.
pub async fn extract_request_context_cancellable(
    body: Arc<FramedBody>,
    max_field_bytes: usize,
    max_depth: usize,
    cancel: &CancellationToken,
) -> Result<RequestContext, String> {
    let abort_flag = Arc::new(AtomicBool::new(false));
    let abort_clone = Arc::clone(&abort_flag);
    ACTIVE_PARSER_TASKS.fetch_add(1, Ordering::SeqCst);
    let task_guard = ParserTaskGuard;
    let mut handle = tokio::task::spawn_blocking(move || {
        let _guard = task_guard;
        if let Some(lock) = TEST_PARSER_HOLD.get() {
            let maybe_hold = lock.lock().ok().and_then(|g| g.clone());
            if let Some(hold) = maybe_hold {
                hold.enter_and_wait(std::time::Duration::from_secs(15));
            }
        }
        match body.as_ref() {
            FramedBody::InMemory { data, .. } => extract_request_context_from_reader(
                Cursor::new(data.as_ref()),
                max_field_bytes,
                max_depth,
                Some(abort_clone),
            ),
            FramedBody::Spilled { guard, len } => {
                let mut file = guard
                    .file
                    .as_file()
                    .try_clone()
                    .map_err(|_| "failed to clone spool file handle".to_string())?;
                file.seek(SeekFrom::Start(0))
                    .map_err(|_| "failed to seek spool file".to_string())?;
                let reader = BufReader::with_capacity(8192, file.take(*len));
                extract_request_context_from_reader(
                    reader,
                    max_field_bytes,
                    max_depth,
                    Some(abort_clone),
                )
            }
        }
    });

    tokio::select! {
        res = &mut handle => {
            res.map_err(|_| "XML parser blocking task failed".to_string())?
        }
        _ = cancel.cancelled() => {
            abort_flag.store(true, Ordering::Relaxed);
            Err("XML extraction cancelled".to_string())
        }
    }
}

pub fn extract_request_context_from_bytes(
    data: &[u8],
    max_field_bytes: usize,
    max_depth: usize,
) -> Result<RequestContext, String> {
    extract_request_context_from_reader(Cursor::new(data), max_field_bytes, max_depth, None)
}

#[derive(Debug)]
enum XmlToken {
    Start {
        local: String,
        attrs: Vec<(String, String)>,
        is_empty: bool,
    },
    End {
        local: String,
    },
    Text(String),
    CData(String),
    SkippedData,
    Decl,
    Doctype,
    Ignore,
}

struct BoundedXmlReader<R: BufRead> {
    reader: R,
    max_field_bytes: usize,
    max_depth: usize,
    depth: usize,
    tag_stack: Vec<String>,
    bom_checked: bool,
    eof: bool,
    abort_flag: Option<Arc<AtomicBool>>,
}

fn kmp_prefix_table(seq: &[u8]) -> Vec<usize> {
    let mut lps = vec![0usize; seq.len()];
    let mut len = 0usize;
    let mut i = 1usize;
    while i < seq.len() {
        if seq[i] == seq[len] {
            len += 1;
            lps[i] = len;
            i += 1;
        } else if len != 0 {
            len = lps[len - 1];
        } else {
            lps[i] = 0;
            i += 1;
        }
    }
    lps
}

fn kmp_advance(seq: &[u8], lps: &[usize], mut matched: usize, b: u8) -> usize {
    while matched > 0 && b != seq[matched] {
        matched = lps[matched - 1];
    }
    if b == seq[matched] {
        matched += 1;
    }
    matched
}

impl<R: BufRead> BoundedXmlReader<R> {
    fn new(
        reader: R,
        max_field_bytes: usize,
        max_depth: usize,
        abort_flag: Option<Arc<AtomicBool>>,
    ) -> Self {
        Self {
            reader,
            max_field_bytes,
            max_depth,
            depth: 0,
            tag_stack: Vec::new(),
            bom_checked: false,
            eof: false,
            abort_flag,
        }
    }

    fn peek_byte(&mut self) -> Result<Option<u8>, String> {
        if let Some(flag) = &self.abort_flag {
            if flag.load(Ordering::Relaxed) {
                return Err("XML extraction cancelled".to_string());
            }
        }
        loop {
            let (first_byte, is_bom, maybe_split_bom) = {
                let buf = self
                    .reader
                    .fill_buf()
                    .map_err(|e| format!("XML read error: {e}"))?;
                if buf.is_empty() {
                    self.eof = true;
                    return Ok(None);
                }
                (
                    buf[0],
                    buf.starts_with(&[0xEF, 0xBB, 0xBF]),
                    buf.len() < 3 && [0xEF, 0xBB, 0xBF].starts_with(buf),
                )
            };
            if !self.bom_checked {
                self.bom_checked = true;
                if is_bom {
                    self.reader.consume(3);
                    continue;
                } else if maybe_split_bom {
                    let mut read_len = 0;
                    while read_len < 3 {
                        let next_b = {
                            let avail = self
                                .reader
                                .fill_buf()
                                .map_err(|e| format!("XML read error: {e}"))?;
                            if avail.is_empty() {
                                None
                            } else {
                                Some(avail[0])
                            }
                        };
                        match next_b {
                            Some(b) if b == [0xEF, 0xBB, 0xBF][read_len] => {
                                read_len += 1;
                                self.reader.consume(1);
                            }
                            Some(_) => return Err("invalid UTF-8 BOM".to_string()),
                            None => break,
                        }
                    }
                    if read_len == 3 {
                        continue;
                    } else if read_len > 0 {
                        return Err("truncated UTF-8 BOM".to_string());
                    }
                }
            }
            return Ok(Some(first_byte));
        }
    }

    fn read_byte(&mut self) -> Result<Option<u8>, String> {
        let b = self.peek_byte()?;
        if b.is_some() {
            self.reader.consume(1);
        }
        Ok(b)
    }

    fn push_bounded(buf: &mut Vec<u8>, byte: u8, max: usize) -> Result<(), String> {
        if buf.len() >= max {
            return Err(format!(
                "XmlLimitExceeded: XML token exceeds max_xml_field_bytes ({max})"
            ));
        }
        buf.push(byte);
        Ok(())
    }

    fn read_until_sequence(&mut self, seq: &[u8]) -> Result<Vec<u8>, String> {
        let lps = kmp_prefix_table(seq);
        let mut out = Vec::new();
        let mut matched = 0usize;
        while matched < seq.len() {
            let b = self
                .read_byte()?
                .ok_or_else(|| "unexpected EOF in XML construct".to_string())?;
            Self::push_bounded(&mut out, b, self.max_field_bytes + seq.len())?;
            matched = kmp_advance(seq, &lps, matched, b);
        }
        let content_len = out.len().saturating_sub(seq.len());
        if content_len > self.max_field_bytes {
            return Err(format!(
                "XmlLimitExceeded: XML token exceeds max_xml_field_bytes ({})",
                self.max_field_bytes
            ));
        }
        out.truncate(content_len);
        Ok(out)
    }

    fn skip_until_sequence(&mut self, seq: &[u8]) -> Result<(), String> {
        let lps = kmp_prefix_table(seq);
        let mut matched = 0usize;
        while matched < seq.len() {
            let b = self
                .read_byte()?
                .ok_or_else(|| "unexpected EOF in <data>".to_string())?;
            matched = kmp_advance(seq, &lps, matched, b);
        }
        Ok(())
    }

    /// Skips `<data>...</data>` in strictly O(1) RAM while enforcing `max_depth` and matching tag names.
    fn skip_data_element(&mut self) -> Result<(), String> {
        let data_depth = self.depth;
        while self.depth >= data_depth {
            // Fast-forward until '<' using fill_buf chunks
            loop {
                if let Some(flag) = &self.abort_flag {
                    if flag.load(Ordering::Relaxed) {
                        return Err("XML extraction cancelled".to_string());
                    }
                }
                let buf = self
                    .reader
                    .fill_buf()
                    .map_err(|_| "XML read error in <data>".to_string())?;
                if buf.is_empty() {
                    return Err("unexpected EOF inside <data>".to_string());
                }
                if let Some(pos) = buf.iter().position(|&b| b == b'<') {
                    self.reader.consume(pos + 1);
                    break;
                } else {
                    let len = buf.len();
                    self.reader.consume(len);
                }
            }

            let next = self
                .peek_byte()?
                .ok_or_else(|| "unexpected EOF after '<' in <data>".to_string())?;
            if next == b'!' {
                self.read_byte()?;
                let n2 = self.peek_byte()?;
                if n2 == Some(b'-') {
                    self.read_byte()?;
                    if self.peek_byte()? == Some(b'-') {
                        self.read_byte()?;
                        self.skip_until_sequence(b"-->")?;
                        continue;
                    }
                    return Err("malformed XML comment inside <data>".to_string());
                } else if n2 == Some(b'[') {
                    let mut prefix = [0u8; 7];
                    for slot in &mut prefix {
                        *slot = self
                            .read_byte()?
                            .ok_or_else(|| "unexpected EOF in <data> CDATA".to_string())?;
                    }
                    if &prefix == b"[CDATA[" {
                        self.skip_until_sequence(b"]]>")?;
                        continue;
                    }
                    return Err("malformed XML <![...] inside <data>".to_string());
                }
                return Err("unexpected XML markup declaration inside <data>".to_string());
            } else if next == b'?' {
                self.read_byte()?;
                let pi_bytes = self.read_until_sequence(b"?>")?;
                if pi_bytes.len() >= 3
                    && pi_bytes[..3].eq_ignore_ascii_case(b"xml")
                    && pi_bytes
                        .get(3)
                        .is_none_or(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
                {
                    return Err("unexpected <?xml?> declaration inside <data>".to_string());
                }
            } else if next == b'/' {
                self.read_byte()?;
                let close_name = self.read_tag_name_until_gt()?;
                let expected = self
                    .tag_stack
                    .pop()
                    .ok_or_else(|| "unexpected closing tag inside <data>".to_string())?;
                if expected != close_name {
                    return Err("mismatched closing tag inside <data>".to_string());
                }
                self.depth -= 1;
            } else {
                let (open_name, is_empty) = self.read_and_validate_open_tag_in_data()?;
                if is_empty {
                    if self.depth + 1 > self.max_depth {
                        return Err(format!(
                            "XmlLimitExceeded: XML depth {} exceeds max_xml_depth ({})",
                            self.depth + 1,
                            self.max_depth
                        ));
                    }
                } else {
                    self.depth += 1;
                    if self.depth > self.max_depth {
                        return Err(format!(
                            "XmlLimitExceeded: XML depth {} exceeds max_xml_depth ({})",
                            self.depth, self.max_depth
                        ));
                    }
                    self.tag_stack.push(open_name);
                }
            }
        }
        Ok(())
    }

    fn read_tag_name_until_gt(&mut self) -> Result<String, String> {
        let mut buf = Vec::with_capacity(32);
        loop {
            let b = self
                .read_byte()?
                .ok_or_else(|| "unexpected EOF in closing tag inside <data>".to_string())?;
            if b == b'>' {
                break;
            }
            Self::push_bounded(&mut buf, b, self.max_field_bytes)?;
        }
        let s = std::str::from_utf8(&buf)
            .map_err(|_| "invalid UTF-8 closing tag inside <data>".to_string())?
            .trim_end_matches([' ', '\t', '\r', '\n']);
        if s.is_empty()
            || s.chars()
                .any(|c| matches!(c, ' ' | '\t' | '\r' | '\n' | '<' | '>' | '/' | '='))
        {
            return Err("malformed closing tag inside <data>".to_string());
        }
        Ok(s.to_string())
    }

    fn read_and_validate_open_tag_in_data(&mut self) -> Result<(String, bool), String> {
        let mut tag_buf = Vec::with_capacity(64);
        tag_buf.push(b'<');
        let mut quote: Option<u8> = None;
        loop {
            let b = self
                .read_byte()?
                .ok_or_else(|| "unexpected EOF in tag inside <data>".to_string())?;
            Self::push_bounded(&mut tag_buf, b, self.max_field_bytes)?;
            match quote {
                Some(q) if b == q => quote = None,
                None if b == b'"' || b == b'\'' => quote = Some(b),
                None if b == b'<' => return Err("unexpected '<' inside XML tag in <data>".to_string()),
                None if b == b'>' => break,
                _ => {}
            }
        }
        let mut qr = Reader::from_reader(tag_buf.as_slice());
        qr.config_mut().trim_text(false);
        qr.config_mut().check_end_names = false;
        let mut ev_buf = Vec::new();
        match qr.read_event_into(&mut ev_buf) {
            Ok(Event::Start(e)) => {
                let _ = parse_attrs(&e)?;
                let name = String::from_utf8(e.name().as_ref().to_vec())
                    .map_err(|_| "invalid UTF-8 tag name in <data>".to_string())?;
                Ok((name, false))
            }
            Ok(Event::Empty(e)) => {
                let _ = parse_attrs(&e)?;
                let name = String::from_utf8(e.name().as_ref().to_vec())
                    .map_err(|_| "invalid UTF-8 tag name in <data>".to_string())?;
                Ok((name, true))
            }
            Ok(_) => Err("unexpected XML event in <data> tag".to_string()),
            Err(_) => Err("malformed XML tag in <data>".to_string()),
        }
    }

    fn next_token(&mut self) -> Result<Option<XmlToken>, String> {
        loop {
            let Some(first) = self.peek_byte()? else {
                if !self.tag_stack.is_empty() {
                    return Err("unclosed XML tags at EOF".to_string());
                }
                return Ok(None);
            };

            if first != b'<' {
                let mut text_bytes = Vec::new();
                loop {
                    let buf = self
                        .reader
                        .fill_buf()
                        .map_err(|e| format!("XML read error: {e}"))?;
                    if buf.is_empty() {
                        break;
                    }
                    if let Some(pos) = buf.iter().position(|&b| b == b'<') {
                        if text_bytes.len() + pos > self.max_field_bytes {
                            return Err(format!(
                                "XmlLimitExceeded: text node exceeds max_xml_field_bytes ({})",
                                self.max_field_bytes
                            ));
                        }
                        text_bytes.extend_from_slice(&buf[..pos]);
                        self.reader.consume(pos);
                        break;
                    } else {
                        if text_bytes.len() + buf.len() > self.max_field_bytes {
                            return Err(format!(
                                "XmlLimitExceeded: text node exceeds max_xml_field_bytes ({})",
                                self.max_field_bytes
                            ));
                        }
                        text_bytes.extend_from_slice(buf);
                        let len = buf.len();
                        self.reader.consume(len);
                    }
                }
                if text_bytes.is_empty() {
                    continue;
                }
                let text_str = std::str::from_utf8(&text_bytes)
                    .map_err(|_| "invalid UTF-8 in XML text".to_string())?;
                let unescaped = BytesText::from_escaped(text_str)
                    .unescape()
                    .map_err(|_| "invalid XML entity in text".to_string())?
                    .into_owned();
                return Ok(Some(XmlToken::Text(unescaped)));
            }

            let mut tag_buf = Vec::with_capacity(64);
            tag_buf.push(self.read_byte()?.unwrap());
            let next = self
                .peek_byte()?
                .ok_or_else(|| "unexpected EOF after '<'".to_string())?;

            if next == b'!' {
                tag_buf.push(self.read_byte()?.unwrap());
                let n2 = self
                    .peek_byte()?
                    .ok_or_else(|| "unexpected EOF after '<!'".to_string())?;
                if n2 == b'-' {
                    self.read_byte()?;
                    if self.peek_byte()? == Some(b'-') {
                        self.read_byte()?;
                        let _ = self.read_until_sequence(b"-->")?;
                        return Ok(Some(XmlToken::Ignore));
                    }
                    return Err("malformed XML comment".to_string());
                } else if n2 == b'[' {
                    let mut prefix = [0u8; 7];
                    for slot in &mut prefix {
                        *slot = self
                            .read_byte()?
                            .ok_or_else(|| "unexpected EOF in CDATA".to_string())?;
                    }
                    if &prefix == b"[CDATA[" {
                        let cdata_bytes = self.read_until_sequence(b"]]>")?;
                        let cdata_str = String::from_utf8(cdata_bytes)
                            .map_err(|_| "invalid UTF-8 in CDATA".to_string())?;
                        return Ok(Some(XmlToken::CData(cdata_str)));
                    }
                    return Err("malformed XML <![...] construct".to_string());
                } else {
                    let mut quote: Option<u8> = None;
                    loop {
                        let b = self
                            .read_byte()?
                            .ok_or_else(|| "unexpected EOF in <!...>".to_string())?;
                        Self::push_bounded(&mut tag_buf, b, self.max_field_bytes)?;
                        match quote {
                            Some(q) if b == q => quote = None,
                            None if b == b'"' || b == b'\'' => quote = Some(b),
                            None if b == b'>' => break,
                            _ => {}
                        }
                    }
                    if tag_buf.starts_with(b"<!DOCTYPE")
                        && tag_buf
                            .get(9)
                            .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
                    {
                        return Ok(Some(XmlToken::Doctype));
                    }
                    return Err("invalid XML markup declaration".to_string());
                }
            } else if next == b'?' {
                self.read_byte()?;
                let pi_bytes = self.read_until_sequence(b"?>")?;
                if pi_bytes.len() >= 3
                    && pi_bytes[..3].eq_ignore_ascii_case(b"xml")
                    && pi_bytes
                        .get(3)
                        .is_none_or(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
                {
                    validate_xml_decl_body(&pi_bytes)?;
                    return Ok(Some(XmlToken::Decl));
                }
                return Ok(Some(XmlToken::Ignore));
            }

            let mut quote: Option<u8> = None;
            loop {
                let b = self
                    .read_byte()?
                    .ok_or_else(|| "unexpected EOF inside XML tag".to_string())?;
                Self::push_bounded(&mut tag_buf, b, self.max_field_bytes)?;
                match quote {
                    Some(q) if b == q => quote = None,
                    None if b == b'"' || b == b'\'' => quote = Some(b),
                    None if b == b'<' => return Err("unexpected '<' inside XML tag".to_string()),
                    None if b == b'>' => break,
                    _ => {}
                }
            }

            if tag_buf.starts_with(b"</") {
                let inner = &tag_buf[2..tag_buf.len() - 1];
                let trimmed = std::str::from_utf8(inner)
                    .map_err(|_| "invalid UTF-8 closing tag name".to_string())?
                    .trim_end_matches([' ', '\t', '\r', '\n']);
                if trimmed.is_empty()
                    || trimmed
                        .chars()
                        .any(|c| matches!(c, ' ' | '\t' | '\r' | '\n' | '<' | '>' | '/' | '='))
                {
                    return Err("malformed closing tag".to_string());
                }
                let full_name = trimmed.to_string();
                let local = String::from_utf8(local_name(full_name.as_bytes()).to_vec())
                    .map_err(|_| "invalid UTF-8 local name".to_string())?;
                let expected = self
                    .tag_stack
                    .pop()
                    .ok_or_else(|| "unexpected closing tag".to_string())?;
                if expected != full_name {
                    return Err("mismatched closing tag".to_string());
                }
                self.depth -= 1;
                return Ok(Some(XmlToken::End { local }));
            }

            let mut qr = Reader::from_reader(tag_buf.as_slice());
            qr.config_mut().trim_text(false);
            qr.config_mut().check_end_names = false;
            let mut ev_buf = Vec::new();
            match qr.read_event_into(&mut ev_buf) {
                Ok(Event::Start(e)) => {
                    let full_name = String::from_utf8(e.name().as_ref().to_vec())
                        .map_err(|_| "invalid UTF-8 tag name".to_string())?;
                    let local = String::from_utf8(local_name(e.name().as_ref()).to_vec())
                        .map_err(|_| "invalid UTF-8 local name".to_string())?;
                    let attrs = parse_attrs(&e)?;

                    self.depth += 1;
                    if self.depth > self.max_depth {
                        return Err(format!(
                            "XmlLimitExceeded: XML depth {} exceeds max_xml_depth ({})",
                            self.depth, self.max_depth
                        ));
                    }
                    self.tag_stack.push(full_name);

                    if local == "data" {
                        self.skip_data_element()?;
                        return Ok(Some(XmlToken::SkippedData));
                    }

                    return Ok(Some(XmlToken::Start {
                        local,
                        attrs,
                        is_empty: false,
                    }));
                }
                Ok(Event::Empty(e)) => {
                    let local = String::from_utf8(local_name(e.name().as_ref()).to_vec())
                        .map_err(|_| "invalid UTF-8 local name".to_string())?;
                    let attrs = parse_attrs(&e)?;

                    if self.depth + 1 > self.max_depth {
                        return Err(format!(
                            "XmlLimitExceeded: XML depth {} exceeds max_xml_depth ({})",
                            self.depth + 1,
                            self.max_depth
                        ));
                    }
                    return Ok(Some(XmlToken::Start {
                        local,
                        attrs,
                        is_empty: true,
                    }));
                }
                Ok(_) => {
                    return Err("unexpected XML event in tag".to_string());
                }
                Err(_) => {
                    return Err("malformed XML tag".to_string());
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommentTarget {
    Call,
    Params,
    NewVersionInfo,
    OldVersionInfo,
    NewVersionLabel,
}

fn path_eq(path: &[String], expected: &[&str]) -> bool {
    path.len() == expected.len() && path.iter().zip(expected).all(|(a, b)| a == b)
}

fn extract_request_context_from_reader<R: BufRead>(
    reader: R,
    max_field_bytes: usize,
    max_depth: usize,
    abort_flag: Option<Arc<AtomicBool>>,
) -> Result<RequestContext, String> {
    let mut xml = BoundedXmlReader::new(reader, max_field_bytes, max_depth, abort_flag);

    let mut call_meta: Option<RequestMetadata> = None;
    let mut call_closed = false;
    let mut user: Option<String> = None;

    let mut call_comment: Option<String> = None;
    let mut params_comment: Option<String> = None;
    let mut new_info_comment: Option<String> = None;
    let mut old_info_comment: Option<String> = None;
    let mut label_comment: Option<String> = None;

    let mut config_version: Option<String> = None;
    let mut label: Option<String> = None;

    let mut path: Vec<String> = Vec::new();
    let mut active_comment: Option<(CommentTarget, usize, String)> = None;
    let mut seen_decl = false;
    let mut seen_doctype = false;
    let mut seen_pre_root_other = false;

    while let Some(tok) = xml.next_token()? {
        match tok {
            XmlToken::Start {
                local,
                attrs,
                is_empty,
            } => {
                if call_closed {
                    return Err("unexpected XML element after closing </call>".to_string());
                }

                path.push(local.clone());

                if call_meta.is_none() {
                    if path_eq(&path, &["call"]) {
                        let meta = extract_call_metadata(&attrs)?;
                        call_meta = Some(meta);
                        if is_empty {
                            path.pop();
                            call_closed = true;
                        }
                        continue;
                    } else {
                        return Err("unexpected root XML element before <call>".to_string());
                    }
                }

                let method_str = call_meta
                    .as_ref()
                    .and_then(|m| m.method.as_deref())
                    .unwrap_or("");

                if path_eq(&path, &["call", "auth"]) {
                    if let Some(u) = get_attr(&attrs, "user") {
                        user = Some(u.to_string());
                    }
                } else if (method_str == "DevDepot_commitObjects"
                    && path_eq(&path, &["call", "params", "code"]))
                    || (method_str == "DevDepot_changeVersion"
                        && path_eq(&path, &["call", "params", "newVersion", "info", "code"]))
                {
                    if let Some(v) = get_attr(&attrs, "value") {
                        config_version = Some(v.to_string());
                    }
                } else if method_str == "DevDepot_changeVersion"
                    && path_eq(&path, &["call", "params", "newVersion", "label", "name"])
                {
                    if let Some(v) = get_attr(&attrs, "value") {
                        label = Some(v.to_string());
                    }
                } else {
                    let target = match method_str {
                        "DevDepot_commitObjects" => {
                            if path_eq(&path, &["call", "params", "comment"]) {
                                Some(CommentTarget::Params)
                            } else if path_eq(&path, &["call", "comment"]) {
                                Some(CommentTarget::Call)
                            } else {
                                None
                            }
                        }
                        "DevDepot_changeVersion" => {
                            if path_eq(&path, &["call", "params", "newVersion", "info", "comment"])
                            {
                                Some(CommentTarget::NewVersionInfo)
                            } else if path_eq(
                                &path,
                                &["call", "params", "oldVersion", "info", "comment"],
                            ) {
                                Some(CommentTarget::OldVersionInfo)
                            } else if path_eq(
                                &path,
                                &["call", "params", "newVersion", "label", "comment"],
                            ) {
                                Some(CommentTarget::NewVersionLabel)
                            } else if path_eq(&path, &["call", "comment"]) {
                                Some(CommentTarget::Call)
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    if let Some(t) = target {
                        if is_empty {
                            assign_comment(
                                t,
                                String::new(),
                                &mut call_comment,
                                &mut params_comment,
                                &mut new_info_comment,
                                &mut old_info_comment,
                                &mut label_comment,
                            );
                        } else {
                            active_comment = Some((t, path.len(), String::new()));
                        }
                    }
                }

                if is_empty {
                    path.pop();
                }
            }
            XmlToken::End { local } => {
                if let Some((_, c_depth, _)) = &active_comment {
                    if local == "comment" && path.len() == *c_depth {
                        let (t, _, acc) = active_comment.take().unwrap();
                        assign_comment(
                            t,
                            acc,
                            &mut call_comment,
                            &mut params_comment,
                            &mut new_info_comment,
                            &mut old_info_comment,
                            &mut label_comment,
                        );
                    }
                }
                if path_eq(&path, &["call"]) {
                    call_closed = true;
                }
                path.pop();
            }
            XmlToken::Text(s) => {
                if call_meta.is_none() || call_closed {
                    if !s.trim().is_empty() {
                        return Err("unexpected non-whitespace text outside <call>".to_string());
                    }
                    if call_meta.is_none() {
                        seen_pre_root_other = true;
                    }
                } else if let Some((_, _, ref mut acc)) = active_comment {
                    if acc.len() + s.len() > max_field_bytes {
                        return Err(format!(
                            "XmlLimitExceeded: accumulated comment field exceeds max_xml_field_bytes ({max_field_bytes})"
                        ));
                    }
                    acc.push_str(&s);
                }
            }
            XmlToken::CData(s) => {
                if call_meta.is_none() || call_closed {
                    return Err("unexpected CDATA outside <call>".to_string());
                }
                if let Some((_, _, ref mut acc)) = active_comment {
                    if acc.len() + s.len() > max_field_bytes {
                        return Err(format!(
                            "XmlLimitExceeded: accumulated comment field exceeds max_xml_field_bytes ({max_field_bytes})"
                        ));
                    }
                    acc.push_str(&s);
                }
            }
            XmlToken::SkippedData => {
                if call_meta.is_none() || call_closed {
                    return Err("unexpected <data> element outside <call>".to_string());
                }
            }
            XmlToken::Decl => {
                if call_meta.is_some() || call_closed || seen_decl || seen_doctype || seen_pre_root_other {
                    return Err("misplaced or duplicate <?xml?> declaration".to_string());
                }
                seen_decl = true;
            }
            XmlToken::Doctype => {
                if call_meta.is_some() || call_closed || seen_doctype {
                    return Err("misplaced or duplicate <!DOCTYPE> declaration".to_string());
                }
                seen_doctype = true;
            }
            XmlToken::Ignore => {
                if call_meta.is_none() {
                    seen_pre_root_other = true;
                }
            }
        }
    }

    let meta = call_meta.ok_or_else(|| "missing <call> element in XML".to_string())?;
    let method = meta
        .method
        .ok_or_else(|| "missing 'name' attribute on <call>".to_string())?;
    let comment = match method.as_str() {
        "DevDepot_commitObjects" => params_comment.or(call_comment).unwrap_or_default(),
        "DevDepot_changeVersion" => new_info_comment.or(call_comment).unwrap_or_default(),
        _ => call_comment.unwrap_or_default(),
    };

    let mut ctx = RequestContext {
        alias: meta.alias,
        raw_alias: meta.raw_alias,
        method,
        platform_version: meta.platform_version,
        user,
        comment,
        old_comment: old_info_comment,
        config_version,
        label,
        label_comment,
    };
    ctx.normalize_in_place();
    Ok(ctx)
}

fn assign_comment(
    target: CommentTarget,
    value: String,
    call_comment: &mut Option<String>,
    params_comment: &mut Option<String>,
    new_info_comment: &mut Option<String>,
    old_info_comment: &mut Option<String>,
    label_comment: &mut Option<String>,
) {
    match target {
        CommentTarget::Call => *call_comment = Some(value),
        CommentTarget::Params => *params_comment = Some(value),
        CommentTarget::NewVersionInfo => *new_info_comment = Some(value),
        CommentTarget::OldVersionInfo => *old_info_comment = Some(value),
        CommentTarget::NewVersionLabel => *label_comment = Some(value),
    }
}
