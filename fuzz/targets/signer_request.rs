//! What the wallet process asks of an external signer.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| rbw_fuzz::signer_request(data));
