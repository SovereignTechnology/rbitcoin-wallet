//! The reply bytes of one connection that are not written to its socket yet: Core's `m_send_buffer`
//! (`core:src/httpserver.h:585`).

/// Below this many written bytes at the front, they are not moved away.
const COMPACT_MIN: usize = 64 * 1024;

/// A byte queue: replies are appended whole, and the socket takes from the front what it accepts.
///
/// Core uses a `std::vector<std::byte>` and erases the sent bytes from its front after every `send`
/// (`core:src/httpserver.cpp:1315`), which moves the whole rest each time. Here the front is a cursor,
/// and the written part is dropped when it is at least half of the storage, so that a backlog of
/// 32 MiB drained in small writes is moved a bounded number of times. What Core's code sees is the
/// same: [`Self::len`] is its `m_send_buffer.size()`.
#[derive(Debug, Default)]
pub(crate) struct SendBuffer {
    data: Vec<u8>,
    /// How many bytes at the front of `data` are written already.
    written: usize,
}

impl SendBuffer {
    pub(crate) const fn new() -> Self {
        Self {
            data: Vec::new(),
            written: 0,
        }
    }

    /// The number of bytes waiting: Core's `m_send_buffer.size()`.
    pub(crate) const fn len(&self) -> usize {
        self.data.len().saturating_sub(self.written)
    }

    /// Core's `m_send_buffer.empty()`.
    pub(crate) const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Appends one reply: its head, then its body (`core:src/httpserver.cpp:619-624`).
    pub(crate) fn push(&mut self, head: &[u8], body: &[u8]) {
        self.data.extend_from_slice(head);
        self.data.extend_from_slice(body);
    }

    /// The waiting bytes, oldest first: what the next `send` is given.
    pub(crate) fn unsent(&self) -> &[u8] {
        self.data.get(self.written..).unwrap_or_default()
    }

    /// Removes the first `n` waiting bytes, which the socket took (`core:src/httpserver.cpp:1315`). A
    /// buffer that became empty gives its storage back, so that one large reply does not stay
    /// allocated for the life of a connection.
    pub(crate) fn consume(&mut self, n: usize) {
        self.written = self.written.saturating_add(n).min(self.data.len());
        if self.written == self.data.len() {
            self.data = Vec::new();
            self.written = 0;
        } else if self.written >= COMPACT_MIN && self.written >= self.data.len() / 2 {
            self.data.drain(..self.written);
            self.written = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_queue_in_order_and_leave_from_the_front() {
        let mut buffer = SendBuffer::new();
        assert!(buffer.is_empty());
        assert_eq!(buffer.unsent(), b"");
        buffer.push(b"HEAD1\r\n\r\n", b"body1");
        buffer.push(b"HEAD2\r\n\r\n", b"");
        assert_eq!(buffer.len(), 23);
        assert_eq!(buffer.unsent(), b"HEAD1\r\n\r\nbody1HEAD2\r\n\r\n");
        buffer.consume(11);
        assert_eq!(buffer.unsent(), b"dy1HEAD2\r\n\r\n");
        assert_eq!(buffer.len(), 12);
        buffer.consume(0);
        assert_eq!(buffer.len(), 12);
        buffer.push(b"X", b"Y");
        assert_eq!(buffer.unsent(), b"dy1HEAD2\r\n\r\nXY");
        buffer.consume(14);
        assert!(buffer.is_empty());
        assert_eq!(buffer.unsent(), b"");
    }

    #[test]
    fn an_emptied_buffer_gives_its_storage_back() {
        let mut buffer = SendBuffer::new();
        buffer.push(&vec![b'h'; 1000], &vec![b'b'; 1 << 20]);
        buffer.consume(buffer.len());
        assert!(buffer.is_empty());
        assert_eq!(buffer.data.capacity(), 0);
    }

    /// More than was waiting cannot be removed: Core asserts it (`core:src/httpserver.cpp:1314`), this
    /// empties the buffer.
    #[test]
    fn consuming_too_much_empties() {
        let mut buffer = SendBuffer::new();
        buffer.push(b"abc", b"");
        buffer.consume(usize::MAX);
        assert!(buffer.is_empty());
        buffer.push(b"d", b"e");
        assert_eq!(buffer.unsent(), b"de");
    }

    /// A large backlog drained in small writes: the bytes come out in order, and the storage never
    /// holds more than twice what is waiting (plus the threshold below which nothing is moved).
    #[test]
    fn a_backlog_drained_in_small_writes_stays_compact() {
        let total = 3 * 1024 * 1024;
        let payload: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
        let mut buffer = SendBuffer::new();
        buffer.push(&payload[..100], &payload[100..]);
        let mut out = Vec::with_capacity(total);
        while !buffer.is_empty() {
            let step = buffer.unsent().len().min(4093);
            out.extend_from_slice(&buffer.unsent()[..step]);
            buffer.consume(step);
            assert!(
                buffer.data.len() <= buffer.len() * 2 + COMPACT_MIN,
                "{} stored for {} waiting",
                buffer.data.len(),
                buffer.len()
            );
        }
        assert_eq!(out, payload);
    }
}
