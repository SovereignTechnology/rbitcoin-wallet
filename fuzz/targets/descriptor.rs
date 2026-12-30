//! Descriptors.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| rbw_fuzz::descriptor(data));
