//! The negative control of tools/fuzz.sh: it has to be found.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| rbw_fuzz::control(data));
