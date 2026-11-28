//! Certificate fields rendered like Java (`X500Principal.getName()` RFC 2253, BigInteger).

use afirma_core::Certificate;
use der::Encode;

fn keyword(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "2.5.4.3" => "CN",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.9" => "STREET",
        "0.9.2342.19200300.100.1.25" => "DC",
        "0.9.2342.19200300.100.1.1" => "UID",
        _ => return None,
    })
}

fn escape_rfc2253(v: &str) -> String {
    let mut out = String::new();
    let n = v.chars().count();
    for (i, c) in v.chars().enumerate() {
        let special = matches!(c, ',' | '+' | '"' | '\\' | '<' | '>' | ';')
            || (i == 0 && (c == '#' || c == ' '))
            || (i == n - 1 && c == ' ');
        if special {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// RFC 2253 string as produced by `X500Principal.getName()`: last RDN first, known keywords,
/// unknown attribute types as `OID=#hex` of the DER value.
pub fn java_rfc2253(name: &x509_cert::name::Name) -> String {
    let rdns: Vec<_> = name.iter_rdn().collect();
    let mut parts = Vec::new();
    for rdn in rdns.iter().rev() {
        let mut atvs = Vec::new();
        for atv in rdn.iter() {
            let oid = atv.oid.to_string();
            match keyword(&oid) {
                Some(k) => {
                    let text = afirma_core::cert::directory_string(&atv.value).unwrap_or_default();
                    atvs.push(format!("{k}={}", escape_rfc2253(&text)));
                }
                None => {
                    let der = atv.value.to_der().unwrap_or_default();
                    let hex: String = der.iter().map(|b| format!("{b:02x}")).collect();
                    atvs.push(format!("{oid}=#{hex}"));
                }
            }
        }
        parts.push(atvs.join("+"));
    }
    parts.join(",")
}

/// Unsigned big-endian bytes to decimal.
pub fn decimal(bytes: &[u8]) -> String {
    let mut digits: Vec<u8> = vec![0];
    for &b in bytes {
        let mut carry = u32::from(b);
        for d in digits.iter_mut() {
            let v = u32::from(*d) * 256 + carry;
            *d = (v % 10) as u8;
            carry = v / 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    while digits.len() > 1 && *digits.last().unwrap() == 0 {
        digits.pop();
    }
    digits.iter().rev().map(|d| (b'0' + d) as char).collect()
}

pub fn issuer_name(cert: &Certificate) -> String {
    java_rfc2253(cert.issuer())
}

pub fn serial_decimal(cert: &Certificate) -> String {
    decimal(cert.serial_bytes())
}

#[cfg(test)]
mod tests {
    #[test]
    fn decimal_conversion() {
        assert_eq!(super::decimal(&[0x01, 0x00]), "256");
        assert_eq!(super::decimal(&[0x00]), "0");
        assert_eq!(super::decimal(&[0x39, 0xF2]), "14834");
    }
}
