//! Object identifiers used by the signature formats.

use const_oid::ObjectIdentifier as Oid;

macro_rules! oids {
    ($($name:ident = $value:literal;)*) => {
        $(pub const $name: Oid = Oid::new_unwrap($value);)*
    };
}

oids! {
    // Digests
    SHA1 = "1.3.14.3.2.26";
    SHA256 = "2.16.840.1.101.3.4.2.1";
    SHA384 = "2.16.840.1.101.3.4.2.2";
    SHA512 = "2.16.840.1.101.3.4.2.3";
    // Signature algorithms
    RSA_ENCRYPTION = "1.2.840.113549.1.1.1";
    SHA1_WITH_RSA = "1.2.840.113549.1.1.5";
    SHA256_WITH_RSA = "1.2.840.113549.1.1.11";
    SHA384_WITH_RSA = "1.2.840.113549.1.1.12";
    SHA512_WITH_RSA = "1.2.840.113549.1.1.13";
    EC_PUBLIC_KEY = "1.2.840.10045.2.1";
    ECDSA_WITH_SHA1 = "1.2.840.10045.4.1";
    ECDSA_WITH_SHA256 = "1.2.840.10045.4.3.2";
    ECDSA_WITH_SHA384 = "1.2.840.10045.4.3.3";
    ECDSA_WITH_SHA512 = "1.2.840.10045.4.3.4";
    // CMS content types
    ID_DATA = "1.2.840.113549.1.7.1";
    ID_SIGNED_DATA = "1.2.840.113549.1.7.2";
    // CMS / ESS attributes
    CONTENT_TYPE = "1.2.840.113549.1.9.3";
    MESSAGE_DIGEST = "1.2.840.113549.1.9.4";
    SIGNING_TIME = "1.2.840.113549.1.9.5";
    COUNTER_SIGNATURE = "1.2.840.113549.1.9.6";
    CONTENT_HINT = "1.2.840.113549.1.9.16.2.4";
    SIGNING_CERTIFICATE = "1.2.840.113549.1.9.16.2.12";
    SIG_POLICY_ID = "1.2.840.113549.1.9.16.2.15";
    COMMITMENT_TYPE_INDICATION = "1.2.840.113549.1.9.16.2.16";
    SIGNER_LOCATION = "1.2.840.113549.1.9.16.2.17";
    SIGNER_ATTR = "1.2.840.113549.1.9.16.2.18";
    SIGNATURE_TIMESTAMP_TOKEN = "1.2.840.113549.1.9.16.2.14";
    SIGNING_CERTIFICATE_V2 = "1.2.840.113549.1.9.16.2.47";
    SPURI = "1.2.840.113549.1.9.16.5.1";
    MIME_TYPE = "0.4.0.1733.2.1";
    SIGNER_ATTR_V2 = "0.4.0.19122.1.1";
    // X.509 extensions
    CERTIFICATE_POLICIES = "2.5.29.32";
    KEY_USAGE = "2.5.29.15";
    // Attribute types
    AT_COMMON_NAME = "2.5.4.3";
    AT_SURNAME = "2.5.4.4";
    AT_SERIAL_NUMBER = "2.5.4.5";
    AT_ORGANIZATION = "2.5.4.10";
    AT_GIVEN_NAME = "2.5.4.42";
    AT_PSEUDONYM = "2.5.4.65";
    AT_ROLE = "2.5.4.72";
}
