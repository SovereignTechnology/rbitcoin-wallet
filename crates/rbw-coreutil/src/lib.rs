//! Bitcoin Core's string, number and encoding helpers, ported byte for byte.
//!
//! Every public function here is a port of one function of Bitcoin Core v32.1 and names it. The point is not
//! convenience: the wallet front has to accept and reject exactly what Core accepts and rejects, down to which
//! whitespace is trimmed and which integer strings parse.
