//! Bitcoin Core's UniValue JSON reader and writer, ported byte for byte, with a span scanner.
//!
//! "Valid JSON" on a Core RPC endpoint means "what `UniValue::read` accepts", and a number keeps the text it
//! arrived with. This crate is that definition; nothing else in the workspace parses JSON.
