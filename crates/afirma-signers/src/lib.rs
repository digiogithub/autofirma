//! Signature formats compatible with the original AutoFirma.

pub(crate) mod asn1;
pub mod cades;
pub mod facturae;
pub mod format;
pub mod pades;

pub use format::SignFormat;
pub mod policy;
pub mod verify;
pub mod xades;
pub mod xml;

/// Countersignature targets (`CounterSignTarget` in the original).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CounterSignTarget {
    Tree,
    Leafs,
    Nodes,
    Signers,
}

impl CounterSignTarget {
    /// Parses the `target` extraParam; unknown or absent values mean `Leafs`.
    pub fn from_param(value: Option<&str>) -> Self {
        match value.map(|v| v.trim().to_ascii_lowercase()) {
            Some(v) if v == "tree" => Self::Tree,
            Some(v) if v == "nodes" => Self::Nodes,
            Some(v) if v == "signers" => Self::Signers,
            _ => Self::Leafs,
        }
    }
}
