use std::{ptr, slice};

#[repr(C)]
pub struct WireBuffer {
    data: *mut u8,
    len: usize,
    is_motion: bool,
}

impl WireBuffer {
    fn invalid() -> Self {
        Self {
            data: ptr::null_mut(),
            len: 0,
            is_motion: false,
        }
    }

    fn new(bytes: Vec<u8>, is_motion: bool) -> Self {
        let bytes = bytes.into_boxed_slice();
        let len = bytes.len();
        Self {
            data: Box::into_raw(bytes) as *mut u8,
            len,
            is_motion,
        }
    }
}

/// Convert a borrowed frame into a buffer owned by the caller. None signals
/// invalid input. The flag distinguishes compact motion from structured data.
///
/// # Safety
/// A non-null input must reference len readable bytes for this call.
pub unsafe fn convert(
    input: *const u8,
    len: usize,
    codec: impl FnOnce(&[u8]) -> Option<(Vec<u8>, bool)>,
) -> WireBuffer {
    if input.is_null() || len > isize::MAX as usize {
        return WireBuffer::invalid();
    }
    match codec(slice::from_raw_parts(input, len)) {
        Some((bytes, motion)) => WireBuffer::new(bytes, motion),
        None => WireBuffer::invalid(),
    }
}

/// # Safety
/// Release one buffer returned by either conversion function exactly once.
pub unsafe fn release(buffer: WireBuffer) {
    if !buffer.data.is_null() {
        drop(Box::from_raw(ptr::slice_from_raw_parts_mut(
            buffer.data,
            buffer.len,
        )));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn copies_input_and_releases_empty_and_invalid_buffers() {
        unsafe {
            let mut input = vec![7u8];
            let output = convert(input.as_ptr(), input.len(), |bytes| Some((bytes.to_vec(), true)));
            input[0] = 0;
            assert_eq!(*output.data, 7);
            assert!(output.is_motion);
            release(output);
            let empty = convert(input.as_ptr(), 1, |_| Some((vec![], false)));
            assert!(!empty.data.is_null());
            release(empty);
            let invalid = convert(ptr::null(), 1, |_| panic!());
            assert!(invalid.data.is_null());
            release(invalid);
        }
    }
}

#[cfg(feature="loopback-channel")]
pub mod channel;
