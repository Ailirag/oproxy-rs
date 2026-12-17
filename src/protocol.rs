use crate::proxy::{QuotaPermit, ResourceQuotas, TempSpoolGuard};
use crate::xml_parser::{inspect_xml_preamble, XmlPreambleOutcome};
use base64::Engine;
use bytes::{Buf, Bytes, BytesMut};
use std::future::Future;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_util::sync::CancellationToken;

/// Bounded test synchronization hold (used instead of unbounded `Barrier` so panics never hang Tokio).
#[doc(hidden)]
#[derive(Default)]
pub struct TestHold {
    pub entered: AtomicBool,
    pub released: Mutex<bool>,
    pub cvar: std::sync::Condvar,
}

impl TestHold {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn release(&self) {
        if let Ok(mut guard) = self.released.lock() {
            *guard = true;
            self.cvar.notify_all();
        }
    }

    pub fn enter_and_wait(&self, timeout: Duration) {
        self.entered.store(true, Ordering::Release);
        if let Ok(guard) = self.released.lock() {
            let _ = self.cvar.wait_timeout_while(guard, timeout, |r| !*r);
        }
    }
}

static ACTIVE_SPOOL_WRITE_TASKS: AtomicUsize = AtomicUsize::new(0);
static TEST_SPOOL_WRITE_HOLD: OnceLock<Mutex<Option<Arc<TestHold>>>> = OnceLock::new();
static TEST_SPOOL_BARRIER_ENTERED: AtomicBool = AtomicBool::new(false);
static TEST_SPOOL_WRITE_ENOSPC: AtomicBool = AtomicBool::new(false);
static TEST_SPOOL_WRITE_ENOSPC_HIT: AtomicBool = AtomicBool::new(false);
static QUOTA_WAIT_SATURATED: AtomicUsize = AtomicUsize::new(0);

/// Test-only: number of quota waits that drained the full read-ahead + slack buffer and entered
/// the saturated peek/sleep loop (disconnect detection then falls back to the quota timeout).
#[doc(hidden)]
pub fn test_quota_wait_saturated_count() -> usize {
    QUOTA_WAIT_SATURATED.load(Ordering::Acquire)
}

/// Returns the number of currently active blocking spool write/flush operations.
pub fn active_spool_write_tasks() -> usize {
    ACTIVE_SPOOL_WRITE_TASKS.load(Ordering::Acquire)
}

/// Bounded `TestHold` hook for deterministic SCM cleanup deadline verification
/// (replaces the former unbounded `Barrier`; `hold.entered` acks worker entry).
#[doc(hidden)]
pub fn set_test_spool_write_hold(hold: Option<Arc<TestHold>>) {
    TEST_SPOOL_BARRIER_ENTERED.store(false, Ordering::SeqCst);
    let lock = TEST_SPOOL_WRITE_HOLD.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = lock.lock() {
        *guard = hold;
    }
}

/// Test-only helper returning whether the spool write barrier has been entered.
#[doc(hidden)]
pub fn test_spool_barrier_entered() -> bool {
    TEST_SPOOL_BARRIER_ENTERED.load(Ordering::Acquire)
}

/// Test-only hook to simulate `ENOSPC` / `ERROR_DISK_FULL` during blocking spool write/flush.
#[doc(hidden)]
pub fn set_test_spool_write_enospc(fail: bool) {
    if !fail {
        TEST_SPOOL_WRITE_ENOSPC_HIT.store(false, Ordering::SeqCst);
    }
    TEST_SPOOL_WRITE_ENOSPC.store(fail, Ordering::SeqCst);
}

/// Test-only helper returning whether the simulated `ENOSPC` injection was triggered.
#[doc(hidden)]
pub fn test_spool_write_enospc_hit() -> bool {
    TEST_SPOOL_WRITE_ENOSPC_HIT.load(Ordering::Acquire)
}

struct SpoolWriteGuard;

impl SpoolWriteGuard {
    fn new() -> Self {
        ACTIVE_SPOOL_WRITE_TASKS.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

impl Drop for SpoolWriteGuard {
    fn drop(&mut self) {
        ACTIVE_SPOOL_WRITE_TASKS.fetch_sub(1, Ordering::Release);
    }
}

/// Trait for readers that support non-consuming peek to detect EOF even when the read-ahead buffer is saturated.
pub trait AsyncPeekRead: AsyncRead + Unpin {
    fn poll_peek_eof(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>>;
}

impl AsyncPeekRead for tokio::net::TcpStream {
    fn poll_peek_eof(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let mut byte = [0u8; 1];
        let mut rb = ReadBuf::new(&mut byte);
        match tokio::net::TcpStream::poll_peek(self, cx, &mut rb) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(0)) => Poll::Ready(Ok(true)),
            Poll::Ready(Ok(_)) => Poll::Ready(Ok(false)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }
}

impl AsyncPeekRead for tokio::net::tcp::OwnedReadHalf {
    fn poll_peek_eof(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let mut byte = [0u8; 1];
        let mut rb = ReadBuf::new(&mut byte);
        match tokio::net::tcp::OwnedReadHalf::poll_peek(self, cx, &mut rb) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(0)) => Poll::Ready(Ok(true)),
            Poll::Ready(Ok(_)) => Poll::Ready(Ok(false)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }
}

impl AsyncPeekRead for tokio::net::tcp::ReadHalf<'_> {
    fn poll_peek_eof(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let mut byte = [0u8; 1];
        let mut rb = ReadBuf::new(&mut byte);
        match tokio::net::tcp::ReadHalf::poll_peek(self, cx, &mut rb) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(0)) => Poll::Ready(Ok(true)),
            Poll::Ready(Ok(_)) => Poll::Ready(Ok(false)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }
}

type PeekEofFn<R> = fn(&mut R, &mut Context<'_>) -> Poll<io::Result<bool>>;

pub const HELLO: [u8; 5] = [0x53, 0xF5, 0xC6, 0x1A, 0x7B];
pub const END_MARKER: [u8; 4] = [0x66, 0x53, 0xB2, 0xA6];
pub const PING: [u8; 4] = [0x21, 0x47, 0x54, 0xB3];
pub const ECHO_PROBE_PREFIX: [u8; 4] = [0x22, 0x48, 0x55, 0xB5];
pub const ECHO_PROBE_LEN: usize = 20;
pub const ECHO_PROBE_EXACT: [u8; ECHO_PROBE_LEN] = [
    0x22, 0x48, 0x55, 0xB5, 0xD2, 0x72, 0x90, 0x63, 0x1E, 0x93, 0xE4, 0x47, 0x91, 0x7E, 0x20, 0x84,
    0x20, 0x7E, 0x91, 0xFA,
];
pub const CONTROL_FRAME_PREFIX: [u8; 4] = [0x23, 0x49, 0x56, 0xB6];
pub const POST_PREFIX: [u8; 4] = *b"POST";
pub const HTTP_PREFIX: [u8; 4] = *b"HTTP";

const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];
const READ_WINDOW: usize = 64 * 1024;
const MAX_QUOTA_WAIT_READ_BUF: usize = 64 * 1024;
/// Extra bounded read-ahead drained while a quota wait is pending so a FIN queued behind unread
/// socket data becomes observable (`peek` only sees the next byte). Beyond this, EOF detection
/// falls back to the quota wait timeout (bounded; never an unbounded loop).
const MAX_QUOTA_WAIT_SLACK: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Ping,
    EchoProbe([u8; ECHO_PROBE_LEN]),
    Control(Bytes),
    MessageHeader {
        raw_header: Bytes,
        framing: BodyFraming,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyFraming {
    XmlCandidate,
    BinaryLength(u64),
    UnlengthenedOpaque,
}

pub enum FramedBody {
    InMemory {
        data: Bytes,
        _ram_permit: QuotaPermit,
    },
    Spilled {
        guard: TempSpoolGuard,
        len: u64,
    },
}

/// Formats a `crs:call_exception` HTTP/1.1 200 OK response with UTF-8 BOM, Base64-encoded 1C inner error, and `END_MARKER`.
pub fn build_call_exception(message: &str) -> Bytes {
    let sanitized = message.replace('"', "'");
    let normalized = sanitized.replace("\r\n", "\n").replace('\n', "\r\n");

    let inner = format!(
        "{{\r\n\
         {{3ccb2518-9616-4445-aaa7-20048fead174,\"{normalized}\",\r\n\
         {{00000000-0000-0000-0000-000000000000}},\"core83.dll:0x0000000000085BE8 crcore.dll:0x000000000003542A crcore.dll:0x000000000010E48C VCRUNTIME140.dll:0x0000000000001030 VCRUNTIME140.dll:0x00000000000032E8 unknown:0x0000000000000000 crcore.dll:0x00000000000C078F crserver.exe:0x0000000000009399 core83.dll:0x00000000002B256B core83.dll:0x00000000002B259C core83.dll:0x0000000000176F3E ucrtbase.dll:0x0000000000000000 KERNEL32.DLL:0x0000000000000000 unknown:0x0000000000000000 \",\"0000000000000000000000\",00000000-0000-0000-0000-000000000000}},4,\r\n\
         {{\"file://С:\\folder\\confstore\",0}},\"\"}}"
    );

    let mut inner_with_bom = Vec::with_capacity(3 + inner.len());
    inner_with_bom.extend_from_slice(&UTF8_BOM);
    inner_with_bom.extend_from_slice(inner.as_bytes());

    let b64 = base64::engine::general_purpose::STANDARD.encode(&inner_with_bom);
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><crs:call_exception xmlns:crs=\"http://v8.1c.ru/8.2/crs\" clsid=\"3ccb2518-9616-4445-aaa7-20048fead174\">{b64}</crs:call_exception>"
    );
    let content_length = UTF8_BOM.len() + xml.len();
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {content_length}\r\nContent-Type: application/xml\r\n\r\n"
    );

    let mut out = BytesMut::with_capacity(header.len() + content_length + END_MARKER.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(&UTF8_BOM);
    out.extend_from_slice(xml.as_bytes());
    out.extend_from_slice(&END_MARKER);
    out.freeze()
}

pub struct FrameReader<R: AsyncRead + Unpin> {
    reader: R,
    buf: BytesMut,
    max_header_bytes: usize,
    pending_sig_prefix: bool,
    peek_fn: Option<PeekEofFn<R>>,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub fn new(reader: R, max_header_bytes: usize) -> Self {
        Self {
            reader,
            buf: BytesMut::with_capacity(8192),
            max_header_bytes,
            pending_sig_prefix: false,
            peek_fn: None,
        }
    }

    /// Enables non-consuming `poll_peek` EOF detection when the 64 KiB quota-wait read-ahead buffer is saturated.
    pub fn enable_peek(mut self) -> Self
    where
        R: AsyncPeekRead,
    {
        self.peek_fn = Some(R::poll_peek_eof);
        self
    }

    pub fn reader_ref(&self) -> &R {
        &self.reader
    }

    pub fn reader_mut(&mut self) -> &mut R {
        &mut self.reader
    }

    pub fn has_buffered_bytes(&self) -> bool {
        !self.buf.is_empty()
    }

    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    async fn read_more(&mut self, read_timeout: Option<Duration>) -> io::Result<usize> {
        match read_timeout {
            Some(dur) => match tokio::time::timeout(dur, self.reader.read_buf(&mut self.buf)).await
            {
                Ok(res) => res,
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "read timeout while reading from peer",
                )),
            },
            None => self.reader.read_buf(&mut self.buf).await,
        }
    }

    async fn ensure_bytes(
        &mut self,
        needed: usize,
        read_timeout: Option<Duration>,
    ) -> io::Result<bool> {
        while self.buf.len() < needed {
            let n = self.read_more(read_timeout).await?;
            if n == 0 {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub async fn next_frame(&mut self) -> io::Result<Option<Frame>> {
        self.next_frame_inner(None).await
    }

    pub async fn next_frame_with_timeout(
        &mut self,
        read_timeout: Duration,
    ) -> io::Result<Option<Frame>> {
        self.next_frame_inner(Some(read_timeout)).await
    }

    async fn next_frame_inner(&mut self, read_timeout: Option<Duration>) -> io::Result<Option<Frame>> {
        if !self.ensure_bytes(4, read_timeout).await? {
            if self.buf.is_empty() {
                return Ok(None);
            }
            self.pending_sig_prefix = false;
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated message prefix at EOF",
            ));
        }

        let prefix = &self.buf[..4];
        if self.pending_sig_prefix {
            self.pending_sig_prefix = false;
            if prefix != PING
                && prefix != ECHO_PROBE_PREFIX
                && prefix != CONTROL_FRAME_PREFIX
                && prefix != POST_PREFIX
                && prefix != HTTP_PREFIX
                && prefix != END_MARKER
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid continuation after END_MARKER partial signature prefix",
                ));
            }
        }

        if prefix == PING {
            self.buf.advance(4);
            return Ok(Some(Frame::Ping));
        }

        if prefix == ECHO_PROBE_PREFIX {
            if !self.ensure_bytes(ECHO_PROBE_LEN, read_timeout).await? {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated echo probe frame at EOF",
                ));
            }
            let mut payload = [0u8; ECHO_PROBE_LEN];
            payload.copy_from_slice(&self.buf[..ECHO_PROBE_LEN]);
            self.buf.advance(ECHO_PROBE_LEN);
            return Ok(Some(Frame::EchoProbe(payload)));
        }

        if prefix == CONTROL_FRAME_PREFIX {
            if !self.ensure_bytes(8, read_timeout).await? {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated control frame header at EOF",
                ));
            }
            let total_len = u32::from_be_bytes([
                self.buf[4],
                self.buf[5],
                self.buf[6],
                self.buf[7],
            ]) as usize;
            if total_len < 8 || total_len > self.max_header_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid control frame length",
                ));
            }
            if !self.ensure_bytes(total_len, read_timeout).await? {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated control frame body at EOF",
                ));
            }
            let payload = self.buf.split_to(total_len).freeze();
            return Ok(Some(Frame::Control(payload)));
        }

        let is_post = prefix == POST_PREFIX;
        let is_http = prefix == HTTP_PREFIX;
        if is_post || is_http {
            let raw_header = self.read_http_header(read_timeout).await?;
            let framing = parse_http_headers(&raw_header, is_post)?;
            return Ok(Some(Frame::MessageHeader {
                raw_header,
                framing,
            }));
        }

        Ok(Some(Frame::MessageHeader {
            raw_header: Bytes::new(),
            framing: BodyFraming::UnlengthenedOpaque,
        }))
    }

    async fn read_http_header(&mut self, read_timeout: Option<Duration>) -> io::Result<Bytes> {
        let mut scan_pos = 0usize;
        let mut line_len = 0usize;

        loop {
            while scan_pos < self.buf.len() {
                if scan_pos >= self.max_header_bytes {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "HTTP header exceeds max_header_bytes",
                    ));
                }
                let b = self.buf[scan_pos];
                scan_pos += 1;
                if b == b'\n' {
                    if line_len == 0 {
                        return Ok(self.buf.split_to(scan_pos).freeze());
                    }
                    line_len = 0;
                } else if b != b'\r' {
                    line_len += 1;
                }
            }

            if self.buf.len() >= self.max_header_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP header exceeds max_header_bytes",
                ));
            }
            let n = self.read_more(read_timeout).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF while reading HTTP header",
                ));
            }
        }
    }

    pub async fn read_preamble(
        &mut self,
        max_bytes: usize,
    ) -> io::Result<(Bytes, XmlPreambleOutcome)> {
        self.read_preamble_inner(max_bytes, None).await
    }

    pub async fn read_preamble_with_timeout(
        &mut self,
        max_bytes: usize,
        read_timeout: Duration,
    ) -> io::Result<(Bytes, XmlPreambleOutcome)> {
        self.read_preamble_inner(max_bytes, Some(read_timeout)).await
    }

    async fn read_preamble_inner(
        &mut self,
        max_bytes: usize,
        read_timeout: Option<Duration>,
    ) -> io::Result<(Bytes, XmlPreambleOutcome)> {
        let mut preamble = BytesMut::new();

        loop {
            if self.buf.is_empty() {
                let n = self.read_more(read_timeout).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF while reading XML preamble",
                    ));
                }
            }

            let mut hit_end_marker = false;
            let remaining_budget = max_bytes.saturating_sub(preamble.len());

            if let Some(pos) = find_end_marker(&self.buf) {
                let take = if let Some(gt) = self.buf[..pos].iter().position(|&b| b == b'>') {
                    (gt + 1).min(remaining_budget)
                } else {
                    hit_end_marker = pos <= remaining_budget;
                    pos.min(remaining_budget)
                };
                if take > 0 {
                    preamble.extend_from_slice(&self.buf.split_to(take));
                }
            } else {
                let tail = end_marker_tail_prefix_len(&self.buf);
                let safe_len = self.buf.len() - tail;
                if safe_len > 0 {
                    let take = if let Some(gt) = self.buf[..safe_len].iter().position(|&b| b == b'>')
                    {
                        (gt + 1).min(remaining_budget)
                    } else {
                        safe_len.min(remaining_budget)
                    };
                    if take > 0 {
                        preamble.extend_from_slice(&self.buf.split_to(take));
                    }
                }
            }

            if !preamble.is_empty() {
                match inspect_xml_preamble(&preamble) {
                    Ok(XmlPreambleOutcome::Complete(meta)) => {
                        return Ok((preamble.freeze(), XmlPreambleOutcome::Complete(meta)));
                    }
                    Ok(XmlPreambleOutcome::NeedMoreBytes) => {
                        if hit_end_marker {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "XML preamble ended without <call>",
                            ));
                        }
                        if preamble.len() >= max_bytes {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "XML preamble exceeds max_xml_preamble_bytes",
                            ));
                        }
                    }
                    Err(e) => {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, e));
                    }
                }
            } else if hit_end_marker {
                return Ok((
                    Bytes::new(),
                    XmlPreambleOutcome::Complete(Default::default()),
                ));
            } else if max_bytes == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "XML preamble exceeds max_xml_preamble_bytes",
                ));
            }

            if !hit_end_marker {
                // Only read from socket if self.buf has no remaining safe bytes
                let tail = end_marker_tail_prefix_len(&self.buf);
                if self.buf.len() <= tail {
                    let n = self.read_more(read_timeout).await?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF while reading XML preamble",
                        ));
                    }
                }
            }
        }
    }

    pub async fn stream_rest_to<W: AsyncWrite + Unpin>(
        &mut self,
        already_read: &[u8],
        framing: BodyFraming,
        max_bytes: u64,
        writer: &mut W,
    ) -> io::Result<u64> {
        self.stream_rest_to_inner(already_read, framing, max_bytes, writer, None, None)
            .await
    }

    pub async fn stream_rest_to_with_timeouts<W: AsyncWrite + Unpin>(
        &mut self,
        already_read: &[u8],
        framing: BodyFraming,
        max_bytes: u64,
        writer: &mut W,
        read_timeout: Duration,
        write_timeout: Duration,
    ) -> io::Result<u64> {
        self.stream_rest_to_inner(
            already_read,
            framing,
            max_bytes,
            writer,
            Some(read_timeout),
            Some(write_timeout),
        )
        .await
    }

    async fn stream_rest_to_inner<W: AsyncWrite + Unpin>(
        &mut self,
        already_read: &[u8],
        framing: BodyFraming,
        max_bytes: u64,
        writer: &mut W,
        read_timeout: Option<Duration>,
        write_timeout: Option<Duration>,
    ) -> io::Result<u64> {
        let already_len = already_read.len() as u64;
        if already_len > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request body exceeds max_request_body_bytes",
            ));
        }

        match framing {
            BodyFraming::BinaryLength(len) => {
                if already_len + len > max_bytes {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Content-Length exceeds max_request_body_bytes",
                    ));
                }
                if !already_read.is_empty() {
                    write_all_with_timeout(writer, already_read, write_timeout).await?;
                }
                let mut remaining = len;
                while remaining > 0 {
                    if self.buf.is_empty() && self.read_more(read_timeout).await? == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF inside BinaryLength body",
                        ));
                    }
                    let take = (self.buf.len() as u64).min(remaining) as usize;
                    let chunk = self.buf.split_to(take);
                    write_all_with_timeout(writer, &chunk, write_timeout).await?;
                    remaining -= take as u64;
                }
                if !self.ensure_bytes(4, read_timeout).await? {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF before END_MARKER after BinaryLength body",
                    ));
                }
                if self.buf[..4] != END_MARKER {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "missing END_MARKER after BinaryLength body",
                    ));
                }
                self.buf.advance(4);
                write_all_with_timeout(writer, &END_MARKER, write_timeout).await?;
                flush_with_timeout(writer, write_timeout).await?;
                Ok(already_len + len + 4)
            }
            BodyFraming::XmlCandidate => {
                self.stream_until_end_marker(
                    already_read,
                    max_bytes,
                    false,
                    writer,
                    read_timeout,
                    write_timeout,
                )
                .await
            }
            BodyFraming::UnlengthenedOpaque => {
                self.stream_until_end_marker(
                    already_read,
                    max_bytes,
                    true,
                    writer,
                    read_timeout,
                    write_timeout,
                )
                .await
            }
        }
    }

    async fn stream_until_end_marker<W: AsyncWrite + Unpin>(
        &mut self,
        already_read: &[u8],
        max_bytes: u64,
        check_opaque_boundary: bool,
        writer: &mut W,
        read_timeout: Option<Duration>,
        write_timeout: Option<Duration>,
    ) -> io::Result<u64> {
        let mut body_bytes = already_read.len() as u64;
        if !already_read.is_empty() {
            write_all_with_timeout(writer, already_read, write_timeout).await?;
        }

        loop {
            if self.buf.is_empty() && self.read_more(read_timeout).await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF before END_MARKER",
                ));
            }

            if self.buf.len() < 4 {
                let tail = end_marker_tail_prefix_len(&self.buf);
                let safe_len = self.buf.len() - tail;
                if safe_len > 0 {
                    body_bytes = checked_add_limit(body_bytes, safe_len as u64, max_bytes)?;
                    let chunk = self.buf.split_to(safe_len);
                    write_all_with_timeout(writer, &chunk, write_timeout).await?;
                }
                if self.buf.len() < 4 && self.read_more(read_timeout).await? == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF before END_MARKER",
                    ));
                }
                continue;
            }

            let window_len = self.buf.len().min(READ_WINDOW);
            if let Some(pos) = find_end_marker(&self.buf[..window_len]) {
                if pos > 0 {
                    body_bytes = checked_add_limit(body_bytes, pos as u64, max_bytes)?;
                    let chunk = self.buf.split_to(pos);
                    write_all_with_timeout(writer, &chunk, write_timeout).await?;
                }
                let (is_terminator, has_partial_prefix) = if !check_opaque_boundary {
                    (true, false)
                } else {
                    check_opaque_end_marker(&self.buf)
                };
                if !is_terminator {
                    body_bytes = checked_add_limit(body_bytes, 4, max_bytes)?;
                }
                self.buf.advance(4);
                write_all_with_timeout(writer, &END_MARKER, write_timeout).await?;
                if is_terminator {
                    if has_partial_prefix {
                        self.pending_sig_prefix = true;
                    }
                    flush_with_timeout(writer, write_timeout).await?;
                    return Ok(body_bytes + 4);
                }
            } else {
                let safe_len = if window_len < self.buf.len() {
                    window_len - 3
                } else {
                    let tail = end_marker_tail_prefix_len(&self.buf);
                    self.buf.len() - tail
                };
                if safe_len > 0 {
                    body_bytes = checked_add_limit(body_bytes, safe_len as u64, max_bytes)?;
                    let chunk = self.buf.split_to(safe_len);
                    write_all_with_timeout(writer, &chunk, write_timeout).await?;
                } else if self.read_more(read_timeout).await? == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF before END_MARKER",
                    ));
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn buffer_body(
        &mut self,
        already_read: &[u8],
        framing: BodyFraming,
        max_bytes: u64,
        max_memory_body_bytes: usize,
        temp_dir: &Path,
        quotas: &ResourceQuotas,
        cancel: &CancellationToken,
    ) -> io::Result<FramedBody> {
        self.buffer_body_inner(
            already_read,
            framing,
            max_bytes,
            max_memory_body_bytes,
            temp_dir,
            quotas,
            cancel,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn buffer_body_with_timeout(
        &mut self,
        already_read: &[u8],
        framing: BodyFraming,
        max_bytes: u64,
        max_memory_body_bytes: usize,
        temp_dir: &Path,
        quotas: &ResourceQuotas,
        cancel: &CancellationToken,
        read_timeout: Duration,
    ) -> io::Result<FramedBody> {
        self.buffer_body_inner(
            already_read,
            framing,
            max_bytes,
            max_memory_body_bytes,
            temp_dir,
            quotas,
            cancel,
            Some(read_timeout),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn buffer_body_inner(
        &mut self,
        already_read: &[u8],
        framing: BodyFraming,
        max_bytes: u64,
        max_memory_body_bytes: usize,
        temp_dir: &Path,
        quotas: &ResourceQuotas,
        cancel: &CancellationToken,
        read_timeout: Option<Duration>,
    ) -> io::Result<FramedBody> {
        let already_len = already_read.len() as u64;
        if already_len > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request body exceeds max_request_body_bytes",
            ));
        }

        let expected_remaining = match framing {
            BodyFraming::BinaryLength(len) => Some(len),
            BodyFraming::XmlCandidate | BodyFraming::UnlengthenedOpaque => None,
        };
        let mut initial_complete = match expected_remaining {
            Some(len) => self.buf.len() as u64 >= len + 4,
            None => find_end_marker(&self.buf).is_some(),
        };
        let mut sink = BodyBufferSink::new(
            already_read,
            max_memory_body_bytes,
            temp_dir,
            quotas,
            cancel,
            &mut self.reader,
            &mut self.buf,
            &mut initial_complete,
            expected_remaining,
            self.peek_fn,
        )
        .await?;

        match framing {
            BodyFraming::BinaryLength(len) => {
                if already_len + len > max_bytes {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Content-Length exceeds max_request_body_bytes",
                    ));
                }
                let mut remaining = len;
                while remaining > 0 {
                    if self.buf.is_empty() && self.read_more(read_timeout).await? == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF inside BinaryLength body",
                        ));
                    }
                    let take = (self.buf.len() as u64).min(remaining) as usize;
                    let chunk = self.buf.split_to(take);
                    remaining -= take as u64;
                    let mut body_complete = remaining == 0 && self.buf.len() >= 4;
                    sink.push(
                        &chunk,
                        quotas,
                        temp_dir,
                        cancel,
                        &mut self.reader,
                        &mut self.buf,
                        &mut body_complete,
                        Some(remaining),
                        self.peek_fn,
                    )
                    .await?;
                }
                if !self.ensure_bytes(4, read_timeout).await? {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF before END_MARKER after BinaryLength body",
                    ));
                }
                if self.buf[..4] != END_MARKER {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "missing END_MARKER after BinaryLength body",
                    ));
                }
                self.buf.advance(4);
            }
            BodyFraming::XmlCandidate | BodyFraming::UnlengthenedOpaque => {
                let check_opaque = framing == BodyFraming::UnlengthenedOpaque;
                let mut body_bytes = already_len;
                loop {
                    if self.buf.is_empty() && self.read_more(read_timeout).await? == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF before END_MARKER",
                        ));
                    }
                    if self.buf.len() < 4 {
                        let tail = end_marker_tail_prefix_len(&self.buf);
                        let safe_len = self.buf.len() - tail;
                        if safe_len > 0 {
                            body_bytes =
                                checked_add_limit(body_bytes, safe_len as u64, max_bytes)?;
                            let chunk = self.buf.split_to(safe_len);
                            let mut body_complete = false;
                            sink.push(
                                &chunk,
                                quotas,
                                temp_dir,
                                cancel,
                                &mut self.reader,
                                &mut self.buf,
                                &mut body_complete,
                                None,
                                self.peek_fn,
                            )
                            .await?;
                        }
                        if self.buf.len() < 4 && self.read_more(read_timeout).await? == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "EOF before END_MARKER",
                            ));
                        }
                        continue;
                    }

                    let window_len = self.buf.len().min(READ_WINDOW);
                    if let Some(pos) = find_end_marker(&self.buf[..window_len]) {
                        if pos > 0 {
                            body_bytes = checked_add_limit(body_bytes, pos as u64, max_bytes)?;
                            let chunk = self.buf.split_to(pos);
                            let mut body_complete =
                                !check_opaque || check_opaque_end_marker(&self.buf).0;
                            sink.push(
                                &chunk,
                                quotas,
                                temp_dir,
                                cancel,
                                &mut self.reader,
                                &mut self.buf,
                                &mut body_complete,
                                None,
                                self.peek_fn,
                            )
                            .await?;
                        }
                        let (is_terminator, has_partial_prefix) = if !check_opaque {
                            (true, false)
                        } else {
                            check_opaque_end_marker(&self.buf)
                        };
                        self.buf.advance(4);
                        if is_terminator {
                            if has_partial_prefix {
                                self.pending_sig_prefix = true;
                            }
                            break;
                        } else {
                            body_bytes = checked_add_limit(body_bytes, 4, max_bytes)?;
                            let mut body_complete = find_end_marker(&self.buf).is_some();
                            sink.push(
                                &END_MARKER,
                                quotas,
                                temp_dir,
                                cancel,
                                &mut self.reader,
                                &mut self.buf,
                                &mut body_complete,
                                None,
                                self.peek_fn,
                            )
                            .await?;
                        }
                    } else {
                        let safe_len = if window_len < self.buf.len() {
                            window_len - 3
                        } else {
                            let tail = end_marker_tail_prefix_len(&self.buf);
                            self.buf.len() - tail
                        };
                        if safe_len > 0 {
                            body_bytes =
                                checked_add_limit(body_bytes, safe_len as u64, max_bytes)?;
                            let chunk = self.buf.split_to(safe_len);
                            let mut body_complete = find_end_marker(&self.buf).is_some();
                            sink.push(
                                &chunk,
                                quotas,
                                temp_dir,
                                cancel,
                                &mut self.reader,
                                &mut self.buf,
                                &mut body_complete,
                                None,
                                self.peek_fn,
                            )
                            .await?;
                        } else if self.read_more(read_timeout).await? == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "EOF before END_MARKER",
                            ));
                        }
                    }
                }
            }
        }

        sink.finish().await
    }
}

async fn write_all_with_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    write_timeout: Option<Duration>,
) -> io::Result<()> {
    match write_timeout {
        Some(dur) => match tokio::time::timeout(dur, writer.write_all(data)).await {
            Ok(res) => res,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "write timeout while writing to peer",
            )),
        },
        None => writer.write_all(data).await,
    }
}

async fn flush_with_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    write_timeout: Option<Duration>,
) -> io::Result<()> {
    match write_timeout {
        Some(dur) => match tokio::time::timeout(dur, writer.flush()).await {
            Ok(res) => res,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "flush timeout while writing to peer",
            )),
        },
        None => writer.flush().await,
    }
}

/// Awaits a quota future while watching `reader` for premature client EOF/disconnect.
/// If `body_complete` is true (framing terminator already received), a legitimate half-close (`Ok(0)`)
/// is allowed and the quota wait continues normally.
async fn await_quota_with_disconnect<R, F, T>(
    fut: F,
    reader: &mut R,
    buf: &mut BytesMut,
    body_complete: &mut bool,
    expected_remaining: Option<u64>,
    peek_fn: Option<PeekEofFn<R>>,
) -> io::Result<T>
where
    R: AsyncRead + Unpin,
    F: Future<Output = io::Result<T>>,
{
    tokio::pin!(fut);
    let mut tmp = [0u8; 4096];
    let max_slack_buf = MAX_QUOTA_WAIT_READ_BUF + MAX_QUOTA_WAIT_SLACK;
    let mut saturation_noted = false;
    loop {
        if *body_complete {
            return fut.await;
        }
        if buf.len() >= MAX_QUOTA_WAIT_READ_BUF {
            let Some(peek) = peek_fn else {
                return fut.await;
            };
            let peek_fut = std::future::poll_fn(|cx| peek(reader, cx));
            tokio::select! {
                biased;
                res = &mut fut => return res,
                peek_res = peek_fut => {
                    match peek_res {
                        Ok(true) => {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "client disconnected while waiting for quota",
                            ));
                        }
                        Ok(false) => {
                            // If a small boundary overflow (e.g. 65,537 bytes + FIN) sits in the socket,
                            // drain up to MAX_QUOTA_WAIT_SLACK (1 MiB) bounded slack so an immediate FIN behind it is exposed.
                            if buf.len() < max_slack_buf {
                                let slack_read = (max_slack_buf - buf.len()).min(tmp.len());
                                match reader.read(&mut tmp[..slack_read]).await {
                                    Ok(0) => {
                                        return Err(io::Error::new(
                                            io::ErrorKind::UnexpectedEof,
                                            "client disconnected while waiting for quota",
                                        ));
                                    }
                                    Ok(n) => {
                                        buf.extend_from_slice(&tmp[..n]);
                                        *body_complete = match expected_remaining {
                                            Some(rem) => buf.len() as u64 >= rem + 4,
                                            None => find_end_marker(buf).is_some(),
                                        };
                                    }
                                    Err(e) => return Err(e),
                                }
                            } else {
                                if !saturation_noted {
                                    saturation_noted = true;
                                    QUOTA_WAIT_SATURATED.fetch_add(1, Ordering::Release);
                                }
                                tokio::select! {
                                    biased;
                                    res = &mut fut => return res,
                                    _ = tokio::time::sleep(Duration::from_millis(5)) => {}
                                }
                            }
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            continue;
        }
        let avail_budget = MAX_QUOTA_WAIT_READ_BUF - buf.len();
        let max_read = avail_budget.min(tmp.len());
        tokio::select! {
            biased;
            res = &mut fut => return res,
            read_res = reader.read(&mut tmp[..max_read]) => {
                match read_res {
                    Ok(0) => {
                        if *body_complete {
                            return fut.await;
                        }
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "client disconnected while waiting for quota",
                        ));
                    }
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        *body_complete = match expected_remaining {
                            Some(rem) => buf.len() as u64 >= rem + 4,
                            None => find_end_marker(buf).is_some(),
                        };
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    }
}

/// Result of a blocking spool write. Field order is the drop order: spool file/quota and RAM
/// permit are released BEFORE the `SpoolWriteGuard` counter, so the detached-task counter never
/// reaches zero while the worker still owns resources (even if the output is disposed by Tokio
/// after the awaiting future was cancelled).
struct SpoolWriteDone {
    res: io::Result<()>,
    file: std::fs::File,
    ram_permit: Option<QuotaPermit>,
    guard: TempSpoolGuard,
    wguard: SpoolWriteGuard,
}

async fn write_spool_blocking(
    guard: TempSpoolGuard,
    file: std::fs::File,
    data1: Bytes,
    data2: Option<Bytes>,
    flush: bool,
    ram_permit: Option<QuotaPermit>,
) -> io::Result<(TempSpoolGuard, std::fs::File)> {
    let wguard = SpoolWriteGuard::new();
    let done = tokio::task::spawn_blocking(move || {
        let mut f = file;
        let res = (|| -> io::Result<()> {
            if let Some(lock) = TEST_SPOOL_WRITE_HOLD.get() {
                let maybe_hold = lock.lock().ok().and_then(|g| g.clone());
                if let Some(hold) = maybe_hold {
                    TEST_SPOOL_BARRIER_ENTERED.store(true, Ordering::SeqCst);
                    hold.enter_and_wait(Duration::from_secs(15));
                }
            }
            if TEST_SPOOL_WRITE_ENOSPC.load(Ordering::SeqCst) {
                TEST_SPOOL_WRITE_ENOSPC_HIT.store(true, Ordering::SeqCst);
                #[cfg(windows)]
                return Err(io::Error::from_raw_os_error(112)); // ERROR_DISK_FULL
                #[cfg(not(windows))]
                return Err(io::Error::from_raw_os_error(28)); // ENOSPC
            }
            if !data1.is_empty() {
                f.write_all(&data1)?;
            }
            if let Some(d2) = &data2 {
                if !d2.is_empty() {
                    f.write_all(d2)?;
                }
            }
            if flush {
                f.flush()?;
            }
            Ok(())
        })();
        SpoolWriteDone {
            res,
            file: f,
            ram_permit,
            guard,
            wguard,
        }
    })
    .await
    .map_err(|_| io::Error::other("spool write blocking task failed"))?;
    let SpoolWriteDone {
        res,
        file,
        ram_permit,
        guard,
        wguard,
    } = done;
    match res {
        Ok(()) => {
            drop(ram_permit);
            drop(wguard);
            Ok((guard, file))
        }
        Err(e) => {
            drop(file);
            drop(ram_permit);
            drop(guard);
            drop(wguard);
            Err(e)
        }
    }
}

enum BodyBufferSink {
    Memory {
        buf: BytesMut,
        permit: Option<QuotaPermit>,
        max_memory_body_bytes: usize,
    },
    Spilled {
        // Cloned handles are created per write and owned by the blocking worker, so no
        // persistent handle can outlive the quota-owning guard (M-14 drop order).
        guard: Option<TempSpoolGuard>,
        len: u64,
    },
}

impl BodyBufferSink {
    #[allow(clippy::too_many_arguments)]
    async fn new<R: AsyncRead + Unpin>(
        initial: &[u8],
        max_memory_body_bytes: usize,
        temp_dir: &Path,
        quotas: &ResourceQuotas,
        cancel: &CancellationToken,
        reader: &mut R,
        read_buf: &mut BytesMut,
        body_complete: &mut bool,
        expected_remaining: Option<u64>,
        peek_fn: Option<PeekEofFn<R>>,
    ) -> io::Result<Self> {
        if initial.len() <= max_memory_body_bytes {
            match await_quota_with_disconnect(
                quotas.acquire_ram(initial.len(), cancel),
                reader,
                read_buf,
                body_complete,
                expected_remaining,
                peek_fn,
            )
            .await
            {
                Ok(permit) => {
                    let mut buf = BytesMut::with_capacity(initial.len());
                    buf.extend_from_slice(initial);
                    return Ok(Self::Memory {
                        buf,
                        permit: Some(permit),
                        max_memory_body_bytes,
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {}
                Err(e) => return Err(e),
            }
        }

        let mut guard = await_quota_with_disconnect(
            quotas.create_spool(temp_dir, cancel),
            reader,
            read_buf,
            body_complete,
            expected_remaining,
            peek_fn,
        )
        .await?;
        if !initial.is_empty() {
            await_quota_with_disconnect(
                quotas.reserve_spool_bytes(&mut guard, initial.len(), cancel),
                reader,
                read_buf,
                body_complete,
                expected_remaining,
                peek_fn,
            )
            .await?;
            let std_file = guard.file.as_file().try_clone()?;
            let (guard, _) = write_spool_blocking(
                guard,
                std_file,
                Bytes::copy_from_slice(initial),
                None,
                true,
                None,
            )
            .await?;
            return Ok(Self::Spilled {
                guard: Some(guard),
                len: initial.len() as u64,
            });
        }
        Ok(Self::Spilled {
            guard: Some(guard),
            len: 0,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn push<R: AsyncRead + Unpin>(
        &mut self,
        chunk: &[u8],
        quotas: &ResourceQuotas,
        temp_dir: &Path,
        cancel: &CancellationToken,
        reader: &mut R,
        read_buf: &mut BytesMut,
        body_complete: &mut bool,
        expected_remaining: Option<u64>,
        peek_fn: Option<PeekEofFn<R>>,
    ) -> io::Result<()> {
        if chunk.is_empty() {
            return Ok(());
        }
        match self {
            Self::Memory {
                buf,
                permit,
                max_memory_body_bytes,
            } => {
                if buf.len() + chunk.len() <= *max_memory_body_bytes {
                    let p = permit
                        .as_mut()
                        .ok_or_else(|| io::Error::other("RAM permit missing"))?;
                    match await_quota_with_disconnect(
                        quotas.reserve_ram_bytes(p, chunk.len(), cancel),
                        reader,
                        read_buf,
                        body_complete,
                        expected_remaining,
                        peek_fn,
                    )
                    .await
                    {
                        Ok(()) => {
                            buf.extend_from_slice(chunk);
                            return Ok(());
                        }
                        Err(e) if e.kind() == io::ErrorKind::TimedOut => {}
                        Err(e) => return Err(e),
                    }
                }
                let existing = std::mem::take(buf).freeze();
                let mut guard = await_quota_with_disconnect(
                    quotas.create_spool(temp_dir, cancel),
                    reader,
                    read_buf,
                    body_complete,
                    expected_remaining,
                    peek_fn,
                )
                .await?;
                let total = existing.len() + chunk.len();
                await_quota_with_disconnect(
                    quotas.reserve_spool_bytes(&mut guard, total, cancel),
                    reader,
                    read_buf,
                    body_complete,
                    expected_remaining,
                    peek_fn,
                )
                .await?;
                let std_file = guard.file.as_file().try_clone()?;
                let ram_permit = permit.take();
                let (guard, _) = write_spool_blocking(
                    guard,
                    std_file,
                    existing,
                    Some(Bytes::copy_from_slice(chunk)),
                    true,
                    ram_permit,
                )
                .await?;
                *self = Self::Spilled {
                    guard: Some(guard),
                    len: total as u64,
                };
                Ok(())
            }
            Self::Spilled { guard, len } => {
                // Reserve in place: on cancellation/failure the guard stays owned by `self`.
                {
                    let g = guard
                        .as_mut()
                        .ok_or_else(|| io::Error::other("spool guard missing"))?;
                    await_quota_with_disconnect(
                        quotas.reserve_spool_bytes(g, chunk.len(), cancel),
                        reader,
                        read_buf,
                        body_complete,
                        expected_remaining,
                        peek_fn,
                    )
                    .await?;
                }
                let g = guard
                    .take()
                    .ok_or_else(|| io::Error::other("spool guard missing"))?;
                let cloned = g.file.as_file().try_clone()?;
                let (g, _) = write_spool_blocking(
                    g,
                    cloned,
                    Bytes::copy_from_slice(chunk),
                    None,
                    true,
                    None,
                )
                .await?;
                *guard = Some(g);
                *len += chunk.len() as u64;
                Ok(())
            }
        }
    }
    async fn finish(self) -> io::Result<FramedBody> {
        match self {
            Self::Memory { buf, permit, .. } => Ok(FramedBody::InMemory {
                data: buf.freeze(),
                _ram_permit: permit
                    .ok_or_else(|| io::Error::other("RAM permit missing"))?,
            }),
            Self::Spilled { mut guard, len } => {
                let g = guard
                    .take()
                    .ok_or_else(|| io::Error::other("spool guard missing"))?;
                let std_file = g.file.as_file().try_clone()?;
                let (g, _) =
                    write_spool_blocking(g, std_file, Bytes::new(), None, true, None).await?;
                Ok(FramedBody::Spilled { guard: g, len })
            }
        }
    }
}

fn checked_add_limit(cur: u64, add: u64, max_bytes: u64) -> io::Result<u64> {
    let next = cur
        .checked_add(add)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "body length overflow"))?;
    if next > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "request body exceeds max_request_body_bytes",
        ));
    }
    Ok(next)
}

fn find_end_marker(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == END_MARKER)
}

fn end_marker_tail_prefix_len(buf: &[u8]) -> usize {
    let max_check = buf.len().min(3);
    for len in (1..=max_check).rev() {
        if buf[buf.len() - len..] == END_MARKER[..len] {
            return len;
        }
    }
    0
}

/// Returns `(is_terminator, has_1_to_3_byte_partial_prefix)`.
fn check_opaque_end_marker(buf: &[u8]) -> (bool, bool) {
    let remaining = buf.len() - 4;
    if remaining == 0 {
        return (true, false);
    }
    let after = &buf[4..];
    if remaining >= 4 {
        let next = &after[..4];
        let matched = next == PING
            || next == ECHO_PROBE_PREFIX
            || next == CONTROL_FRAME_PREFIX
            || next == POST_PREFIX
            || next == HTTP_PREFIX
            || next == END_MARKER;
        return (matched, false);
    }
    let partial = PING.starts_with(after)
        || ECHO_PROBE_PREFIX.starts_with(after)
        || CONTROL_FRAME_PREFIX.starts_with(after)
        || POST_PREFIX.starts_with(after)
        || HTTP_PREFIX.starts_with(after)
        || END_MARKER.starts_with(after);
    (partial, partial)
}

fn trim_sp_htab(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_valid_media_type(media_type: &str) -> bool {
    let Some((ty, sub)) = media_type.split_once('/') else {
        return false;
    };
    !ty.is_empty()
        && !sub.is_empty()
        && ty.bytes().all(is_http_tchar)
        && sub.bytes().all(is_http_tchar)
}

fn parse_http_headers(raw_header: &[u8], is_post: bool) -> io::Result<BodyFraming> {
    let header_str = std::str::from_utf8(raw_header).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "HTTP header is not valid UTF-8")
    })?;

    let mut content_type: Option<String> = None;
    let mut content_length: Option<u64> = None;

    for line in header_str.split('\n').skip(1) {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("content-type") {
            let media_type = value
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if !is_valid_media_type(&media_type) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid Content-Type media type '{media_type}'"),
                ));
            }
            if let Some(prev) = &content_type {
                if prev != &media_type {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("conflicting Content-Type headers: '{prev}' vs '{media_type}'"),
                    ));
                }
            } else {
                content_type = Some(media_type);
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            let trimmed = trim_sp_htab(value);
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Content-Length header",
                ));
            }
            let parsed = trimmed.parse::<u64>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "Content-Length overflow")
            })?;
            if let Some(prev) = content_length {
                if prev != parsed {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("conflicting Content-Length headers: {prev} vs {parsed}"),
                    ));
                }
            } else {
                content_length = Some(parsed);
            }
        }
    }

    if is_post {
        if let Some(ct) = &content_type {
            if ct.contains("xml") {
                return Ok(BodyFraming::XmlCandidate);
            }
            if ct == "application/octet-stream" {
                return Ok(match content_length {
                    Some(n) => BodyFraming::BinaryLength(n),
                    None => BodyFraming::UnlengthenedOpaque,
                });
            }
        }
        Ok(BodyFraming::XmlCandidate)
    } else {
        Ok(match content_length {
            Some(n) => BodyFraming::BinaryLength(n),
            None => BodyFraming::UnlengthenedOpaque,
        })
    }
}