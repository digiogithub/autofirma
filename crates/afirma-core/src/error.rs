//! Error type shared by all crates.

use thiserror::Error;

/// Broad error categories. Protocol layers map them to the original wire codes
/// (`SAF_xx`, `AFxxxxxx`, `ERR-xx`).
#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid parameter: {0}")]
    InvalidParameter(String),
    #[error("unsupported format: {0}")]
    UnsupportedFormat(String),
    #[error("unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),
    #[error("unsupported operation: {0}")]
    UnsupportedOperation(String),
    #[error("invalid data: {0}")]
    InvalidData(String),
    #[error("invalid signature: {0}")]
    InvalidSignature(String),
    #[error("keystore error: {0}")]
    Keystore(String),
    #[error("keystore locked or wrong password")]
    KeystoreLocked,
    #[error("no valid certificates found")]
    NoCertificates,
    #[error("operation cancelled by the user")]
    Cancelled,
    #[error("signing failed: {0}")]
    Signing(String),
    #[error("encoding error: {0}")]
    Encoding(String),
    #[error("network error: {0}")]
    Network(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<der::Error> for Error {
    fn from(e: der::Error) -> Self {
        Error::Encoding(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
