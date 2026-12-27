use std::io::{BufWriter, Write};

/// Default per-session log size limit (2 MiB).
pub const DEFAULT_MAX_LOG_BYTES: usize = 2 * 1024 * 1024;
/// Minimum non-zero log size limit (64 KiB).
pub const MIN_MAX_LOG_BYTES: usize = 64 * 1024;
/// Maximum configurable log size limit (16 MiB).
pub const MAX_MAX_LOG_BYTES: usize = 16 * 1024 * 1024;
/// In-memory buffer size before an automatic sequential flush (16 KiB).
pub const LOG_BUFFER_CAPACITY: usize = 16 * 1024;
/// Minimum interval between periodic flushes while dirty (15 seconds).
pub const LOG_FLUSH_INTERVAL_MS: u64 = 15_000;
/// Maximum length of a single log message payload before truncation.
pub const MAX_LOG_LINE_BYTES: usize = 1_024;

/// Buffered, repeat-deduplicating, size-bounded log writer.
///
/// Batches lines in a 16 KiB user-space buffer and flushes only when the buffer fills,
/// `LOG_FLUSH_INTERVAL_MS` elapses, or the caller flushes explicitly. Once `max_bytes`
/// is reached, writes one final truncation notice and drops the underlying writer so no
/// further disk writes occur for the remainder of the session.
pub struct BoundedLogger<W: Write> {
    writer: Option<BufWriter<W>>,
    max_bytes: usize,
    bytes_written: usize,
    dirty_bytes: usize,
    last_flush_ms: u64,
    last_msg: String,
    suppressed_repeats: u64,
    capped: bool,
}

impl<W: Write> BoundedLogger<W> {
    #[must_use]
    pub fn new(writer: Option<W>, max_bytes: usize) -> Self {
        let active_writer = if max_bytes == 0 {
            None
        } else {
            writer.map(|w| BufWriter::with_capacity(LOG_BUFFER_CAPACITY, w))
        };
        Self {
            writer: active_writer,
            max_bytes,
            bytes_written: 0,
            dirty_bytes: 0,
            last_flush_ms: 0,
            last_msg: String::new(),
            suppressed_repeats: 0,
            capped: false,
        }
    }

    pub fn write_line(&mut self, elapsed_ms: u64, msg: &str) {
        if self.writer.is_none() {
            return;
        }
        let truncated = truncate_utf8(msg, MAX_LOG_LINE_BYTES);
        if !self.last_msg.is_empty() && truncated == self.last_msg {
            self.suppressed_repeats = self.suppressed_repeats.saturating_add(1);
            return;
        }
        self.emit_pending_repeats(elapsed_ms, false);
        if self.writer.is_none() {
            return;
        }

        self.last_msg.clear();
        self.last_msg.push_str(truncated);

        let line = format!("[+{elapsed_ms:06}ms] {truncated}\n");
        self.write_raw_line(elapsed_ms, &line, true);
    }

    pub fn flush(&mut self, elapsed_ms: u64) {
        if self.writer.is_none() {
            return;
        }
        self.emit_pending_repeats(elapsed_ms, false);
        if self.dirty_bytes > 0
            && let Some(writer) = self.writer.as_mut()
        {
            let _ = writer.flush();
            self.dirty_bytes = 0;
            self.last_flush_ms = elapsed_ms;
        }
    }

    #[must_use]
    pub const fn bytes_written(&self) -> usize {
        self.bytes_written
    }

    #[must_use]
    pub const fn is_capped(&self) -> bool {
        self.capped
    }

    fn emit_pending_repeats(&mut self, elapsed_ms: u64, allow_flush: bool) {
        if self.suppressed_repeats == 0 {
            return;
        }
        let count = self.suppressed_repeats;
        self.suppressed_repeats = 0;
        let line = format!("[+{elapsed_ms:06}ms] ... (previous line repeated {count} times)\n");
        self.write_raw_line(elapsed_ms, &line, allow_flush);
    }

    fn write_raw_line(&mut self, elapsed_ms: u64, line: &str, allow_flush: bool) {
        let Some(writer) = self.writer.as_mut() else {
            return;
        };
        let bytes = line.as_bytes();
        if self.bytes_written.saturating_add(bytes.len()) > self.max_bytes {
            let notice = format!(
                "[+{elapsed_ms:06}ms] netrunner: log size limit ({} bytes) reached; suppressing further writes\n",
                self.max_bytes
            );
            let _ = writer.write_all(notice.as_bytes());
            let _ = writer.flush();
            self.bytes_written = self.bytes_written.saturating_add(notice.len());
            self.dirty_bytes = 0;
            self.capped = true;
            self.writer = None;
            return;
        }

        if writer.write_all(bytes).is_ok() {
            self.bytes_written = self.bytes_written.saturating_add(bytes.len());
            self.dirty_bytes = self.dirty_bytes.saturating_add(bytes.len());
            if self.dirty_bytes >= LOG_BUFFER_CAPACITY
                || (allow_flush
                    && elapsed_ms.saturating_sub(self.last_flush_ms) >= LOG_FLUSH_INTERVAL_MS)
            {
                let _ = writer.flush();
                self.dirty_bytes = 0;
                self.last_flush_ms = elapsed_ms;
            }
        }
    }
}

fn truncate_utf8(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}
