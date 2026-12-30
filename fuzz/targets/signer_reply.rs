//! What an external signer answers.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| rbw_fuzz::signer_reply(data));
