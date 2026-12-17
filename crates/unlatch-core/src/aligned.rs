//! Byte buffers for Win32/NT APIs that write structures into caller memory.
//!
//! A `Vec<u8>` only guarantees 1-byte alignment, so reinterpreting it as a structure that
//! contains pointers or 64-bit fields is undefined behaviour even when the allocator happens to
//! return aligned memory. `AlignedBuf` is backed by `u64` words, so its start is always 8-byte
//! aligned (the strictest alignment any of these structures need).

pub(crate) struct AlignedBuf {
    words: Vec<u64>,
    len: usize,
}

impl AlignedBuf {
    pub(crate) fn new(len: usize) -> Self {
        Self {
            words: vec![0; len.div_ceil(8)],
            len,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// Grows (or shrinks) the buffer to `len` bytes; new bytes are zero.
    pub(crate) fn resize(&mut self, len: usize) {
        self.words.resize(len.div_ceil(8), 0);
        self.len = len;
    }

    pub(crate) fn as_mut_ptr(&mut self) -> *mut u8 {
        self.words.as_mut_ptr().cast()
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        // SAFETY: `words` owns at least `len` initialised bytes.
        unsafe { std::slice::from_raw_parts(self.words.as_ptr().cast(), self.len) }
    }

    /// Reads a `T` at the start of the buffer, or `None` if the buffer is too small.
    ///
    /// # Safety
    /// The first `size_of::<T>()` bytes must hold a valid `T` (true for the plain-data
    /// structures Windows writes here) and `align_of::<T>()` must be at most 8.
    pub(crate) unsafe fn header<T>(&self) -> Option<&T> {
        debug_assert!(std::mem::align_of::<T>() <= 8);
        (self.len >= std::mem::size_of::<T>())
            .then(|| unsafe { &*(self.words.as_ptr() as *const T) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_is_eight_byte_aligned() {
        for len in [1usize, 7, 8, 9, 1023, 4096] {
            let mut buf = AlignedBuf::new(len);
            assert_eq!(buf.as_mut_ptr() as usize % 8, 0);
            assert_eq!(buf.as_bytes().len(), len);
            buf.resize(len * 3 + 1);
            assert_eq!(buf.as_mut_ptr() as usize % 8, 0);
            assert_eq!(buf.len(), len * 3 + 1);
        }
    }
}
