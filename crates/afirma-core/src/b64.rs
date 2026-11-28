//! Base64 helpers matching the variants used by the original AutoFirma.
//!
//! The Java client mixes the standard and the URL-safe alphabets (both with padding) and its
//! decoder accepts either, ignores whitespace and tolerates missing padding. These helpers
//! reproduce that behaviour.

use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::engine::DecodePaddingMode;
use base64::Engine;

const STD: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, GeneralPurposeConfig::new());
const URL: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, GeneralPurposeConfig::new());
const LENIENT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

/// Standard alphabet, with padding.
pub fn encode(data: &[u8]) -> String {
    STD.encode(data)
}

/// URL-safe alphabet (`-`, `_`), with padding (Java `Base64.encode(data, true)`).
pub fn encode_url(data: &[u8]) -> String {
    URL.encode(data)
}

/// Lenient decoder: accepts both alphabets, whitespace and missing padding.
pub fn decode(text: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let normalized: String = text
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .collect();
    LENIENT.decode(normalized.as_bytes())
}

/// Returns true when `text` looks like Base64 (either alphabet) and decodes.
pub fn is_base64(text: &str) -> bool {
    let trimmed = text.trim();
    !trimmed.is_empty()
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+/-_=\r\n\t ".contains(c))
        && decode(trimmed).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_both_alphabets() {
        let data = [0xfbu8, 0xff, 0xbf, 0x00, 0x01];
        assert_eq!(encode(&data), "+/+/AAE=");
        assert_eq!(encode_url(&data), "-_-_AAE=");
        assert_eq!(decode("+/+/AAE=").unwrap(), data);
        assert_eq!(decode("-_-_AAE").unwrap(), data);
        assert_eq!(decode("-_-_\nAAE=").unwrap(), data);
    }

    #[test]
    fn detects_base64() {
        assert!(is_base64("aG9sYQ=="));
        assert!(!is_base64("hola mundo!"));
        assert!(!is_base64(""));
    }
}
