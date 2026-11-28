//! Shared types for the AutoFirma-compatible signing stack.

pub mod algorithm;
pub mod b64;
pub mod cert;
pub mod error;
pub mod filters;
pub mod key;
pub mod mime;
pub mod oids;
pub mod properties;

pub use algorithm::{DigestAlgorithm, KeyAlgorithm, SignatureAlgorithm};
pub use cert::Certificate;
pub use error::{Error, Result};
pub use key::SignerKey;
pub use properties::Properties;

/// `extraParams` of a signing operation (Java properties).
pub type ExtraParams = Properties;
