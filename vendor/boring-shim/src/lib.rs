//! quiche depends on `boring`; mirage-core links `boring2`. Two BoringSSL copies cannot be
//! linked together, so this crate (see `[patch.crates-io]`) forwards one to the other.
pub use boring2::*;
