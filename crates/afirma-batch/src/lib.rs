//! Triphase signing and batch signing (client and server side), compatible with the
//! original `afirma-server-triphase-signer` and `afirma-crypto-batch-client`.

pub mod processors;
pub mod triphase;

pub use processors::CryptoOp;
pub use triphase::{TriSign, TriphaseData};
pub mod batch;
pub mod docmanager;
pub mod client;
