//! Heap backend for non-Linux targets.

use super::SecretMemoryBackend;

pub(super) struct Inner(Box<[u8]>);

pub(super) fn memfd_secret_available() -> bool {
    false
}

pub(super) fn mapping_is_secretmem(_addr: usize) -> bool {
    false
}

pub(super) fn allocate(len: usize) -> (Inner, SecretMemoryBackend) {
    (
        Inner(vec![0u8; len].into_boxed_slice()),
        SecretMemoryBackend::Heap,
    )
}

pub(super) fn ptr(inner: &Inner) -> *const u8 {
    inner.0.as_ptr()
}

pub(super) fn ptr_mut(inner: &mut Inner) -> *mut u8 {
    inner.0.as_mut_ptr()
}

pub(super) fn is_locked(_inner: &Inner) -> bool {
    false
}

pub(super) fn is_dontdump(_inner: &Inner) -> bool {
    false
}

pub(super) fn release(inner: &mut Inner) {
    super::zeroize_slice(&mut inner.0);
}
