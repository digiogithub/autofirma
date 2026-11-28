//! Ciphers for the intermediate server mode (`afirma-crypto-cipher2`).
//!
//! - DES: `DES/ECB/NoPadding` with the 8 ASCII bytes of `key`, zero padding, output
//!   `"<padLen>.<base64url>"`.
//! - AES: `AES/CBC/PKCS5Padding` with key/iv from the `cipher` JSON, output base64url; on
//!   decipher failure it falls back to the legacy DES key.

use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use afirma_core::b64;
use des::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerCipher {
    Des {
        key: [u8; 8],
    },
    Aes {
        key: Vec<u8>,
        iv: Vec<u8>,
        legacy_des: Option<[u8; 8]>,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum CipherError {
    #[error("clave de cifrado no valida")]
    InvalidKey,
    #[error("datos cifrados no validos")]
    InvalidData,
}

fn des_key(k: &str) -> Result<[u8; 8], CipherError> {
    let b = k.as_bytes();
    if b.len() != 8 {
        return Err(CipherError::InvalidKey);
    }
    let mut out = [0u8; 8];
    out.copy_from_slice(b);
    Ok(out)
}

impl ServerCipher {
    pub fn des(key: &str) -> Result<Self, CipherError> {
        Ok(Self::Des { key: des_key(key)? })
    }

    /// Builds the cipher from `key` and/or `cipher` URL parameters (`UrlParameters`).
    pub fn from_params(
        key: Option<&str>,
        cipher_json_b64: Option<&str>,
    ) -> Result<Option<Self>, CipherError> {
        if let Some(c) = cipher_json_b64 {
            let json = b64::decode(c).map_err(|_| CipherError::InvalidKey)?;
            let v: serde_json::Value =
                serde_json::from_slice(&json).map_err(|_| CipherError::InvalidKey)?;
            let algo = v.get("algo").and_then(|a| a.as_str()).unwrap_or("");
            if algo.eq_ignore_ascii_case("AES") {
                let k = v
                    .get("key")
                    .and_then(|x| x.as_str())
                    .ok_or(CipherError::InvalidKey)?;
                let iv = v
                    .get("iv")
                    .and_then(|x| x.as_str())
                    .ok_or(CipherError::InvalidKey)?;
                let legacy = v
                    .get("legacydes")
                    .or_else(|| v.get("legDes"))
                    .and_then(|x| x.as_str())
                    .map(str::to_string)
                    .or_else(|| key.map(str::to_string));
                return Ok(Some(Self::Aes {
                    key: b64::decode(k).map_err(|_| CipherError::InvalidKey)?,
                    iv: b64::decode(iv).map_err(|_| CipherError::InvalidKey)?,
                    legacy_des: legacy.as_deref().map(des_key).transpose()?,
                }));
            }
            if algo.eq_ignore_ascii_case("DES") {
                let k = v
                    .get("key")
                    .and_then(|x| x.as_str())
                    .ok_or(CipherError::InvalidKey)?;
                return Ok(Some(Self::des(k)?));
            }
            return Err(CipherError::InvalidKey);
        }
        key.map(Self::des).transpose()
    }

    pub fn cipher(&self, data: &[u8]) -> Result<String, CipherError> {
        match self {
            Self::Des { key } => Ok(des_cipher(key, data)),
            Self::Aes { key, iv, .. } => {
                let ct = match key.len() {
                    16 => cbc::Encryptor::<aes::Aes128>::new_from_slices(key, iv)
                        .map_err(|_| CipherError::InvalidKey)?
                        .encrypt_padded_vec::<aes::cipher::block_padding::Pkcs7>(data),
                    24 => cbc::Encryptor::<aes::Aes192>::new_from_slices(key, iv)
                        .map_err(|_| CipherError::InvalidKey)?
                        .encrypt_padded_vec::<aes::cipher::block_padding::Pkcs7>(data),
                    32 => cbc::Encryptor::<aes::Aes256>::new_from_slices(key, iv)
                        .map_err(|_| CipherError::InvalidKey)?
                        .encrypt_padded_vec::<aes::cipher::block_padding::Pkcs7>(data),
                    _ => return Err(CipherError::InvalidKey),
                };
                Ok(b64::encode_url(&ct))
            }
        }
    }

    pub fn decipher(&self, text: &str) -> Result<Vec<u8>, CipherError> {
        match self {
            Self::Des { key } => des_decipher(key, text),
            Self::Aes {
                key,
                iv,
                legacy_des,
            } => {
                let res = (|| {
                    let ct = b64::decode(text).map_err(|_| CipherError::InvalidData)?;
                    let out = match key.len() {
                        16 => cbc::Decryptor::<aes::Aes128>::new_from_slices(key, iv)
                            .map_err(|_| CipherError::InvalidKey)?
                            .decrypt_padded_vec::<aes::cipher::block_padding::Pkcs7>(&ct),
                        24 => cbc::Decryptor::<aes::Aes192>::new_from_slices(key, iv)
                            .map_err(|_| CipherError::InvalidKey)?
                            .decrypt_padded_vec::<aes::cipher::block_padding::Pkcs7>(&ct),
                        32 => cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv)
                            .map_err(|_| CipherError::InvalidKey)?
                            .decrypt_padded_vec::<aes::cipher::block_padding::Pkcs7>(&ct),
                        _ => return Err(CipherError::InvalidKey),
                    };
                    out.map_err(|_| CipherError::InvalidData)
                })();
                match (res, legacy_des) {
                    (Ok(v), _) => Ok(v),
                    (Err(e), Some(k)) => des_decipher(k, text).map_err(|_| e),
                    (Err(e), None) => Err(e),
                }
            }
        }
    }
}

fn des_cipher(key: &[u8; 8], data: &[u8]) -> String {
    let c = des::Des::new_from_slice(key).expect("8-byte key");
    let pad = (8 - data.len() % 8) % 8;
    let mut buf = data.to_vec();
    buf.resize(data.len() + pad, 0);
    for block in buf.chunks_mut(8) {
        c.encrypt_block(block.try_into().unwrap());
    }
    format!("{pad}.{}", b64::encode_url(&buf))
}

fn des_decipher(key: &[u8; 8], text: &str) -> Result<Vec<u8>, CipherError> {
    let c = des::Des::new_from_slice(key).map_err(|_| CipherError::InvalidKey)?;
    let (pad, body) = if text.len() > 2 && text.as_bytes()[1] == b'.' {
        (
            usize::from(text.as_bytes()[0].wrapping_sub(b'0')),
            &text[2..],
        )
    } else {
        (0, text)
    };
    let mut buf = b64::decode(body).map_err(|_| CipherError::InvalidData)?;
    if !buf.len().is_multiple_of(8) || pad > 7 {
        return Err(CipherError::InvalidData);
    }
    for block in buf.chunks_mut(8) {
        c.decrypt_block(block.try_into().unwrap());
    }
    buf.truncate(buf.len() - pad);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn des_roundtrip_and_format() {
        let c = ServerCipher::des("12345678").unwrap();
        let ct = c.cipher(b"hola mundo").unwrap();
        assert!(ct.starts_with("6."));
        assert_eq!(c.decipher(&ct).unwrap(), b"hola mundo");
    }

    #[test]
    fn aes_with_legacy_fallback() {
        let json = r#"{"algo":"AES","key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","iv":"AAECAwQFBgcICQoLDA0ODw=="}"#;
        let c = ServerCipher::from_params(Some("87654321"), Some(&b64::encode(json.as_bytes())))
            .unwrap()
            .unwrap();
        let ct = c.cipher(b"datos").unwrap();
        assert_eq!(c.decipher(&ct).unwrap(), b"datos");
        // Data ciphered with the legacy DES key is still accepted.
        let des = ServerCipher::des("87654321")
            .unwrap()
            .cipher(b"viejo")
            .unwrap();
        assert_eq!(c.decipher(&des).unwrap(), b"viejo");
    }
}
