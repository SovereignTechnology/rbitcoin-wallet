//! Wallet dumps.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| rbw_fuzz::dump(data));
