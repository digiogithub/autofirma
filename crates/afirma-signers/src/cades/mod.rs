//! CAdES (CMS SignedData with ETSI attributes), compatible with `AOCAdESSigner`.
//!
//! Every operation is split into a pre-sign step (build the DER blobs to be signed) and a
//! post-sign step (assemble the CMS with the PKCS#1 signatures). One-shot signing composes
//! both with a local [`SignerKey`]; the triphase client/server reuse the same functions.

mod attributes;
mod params;

pub use attributes::SignerKind;
pub use params::CadesConfig;

use crate::CounterSignTarget;
use afirma_core::{
    oids, Certificate, DigestAlgorithm, Error, ExtraParams, Result, SignatureAlgorithm, SignerKey,
};
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{
    CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos,
};
use der::asn1::{OctetString, SetOfVec};
use der::{Any, Decode, Encode, Tag};
use spki::AlgorithmIdentifierOwned;
use x509_cert::attr::{Attribute, Attributes};

/// One blob to be signed with PKCS#1 (the DER of a signed attributes SET).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreSignItem {
    pub signed_attributes: Vec<u8>,
}

fn alg(oid: const_oid::ObjectIdentifier) -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid,
        parameters: Some(Any::null()),
    }
}

fn now() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}

/// Signature algorithm identifier placed in SignerInfo. The original writes `rsaEncryption`
/// for plain signatures and the combined OID for cosignatures and countersignatures.
fn signature_alg_id(algo: SignatureAlgorithm, combined: bool) -> AlgorithmIdentifierOwned {
    match algo.key {
        afirma_core::KeyAlgorithm::Rsa if !combined => alg(oids::RSA_ENCRYPTION),
        afirma_core::KeyAlgorithm::Rsa => alg(algo.oid()),
        afirma_core::KeyAlgorithm::Ec => AlgorithmIdentifierOwned {
            oid: algo.oid(),
            parameters: None,
        },
    }
}

fn build_signer_info(
    cert: &Certificate,
    digest: DigestAlgorithm,
    signed_attrs_der: &[u8],
    signature: &[u8],
    sig_alg: AlgorithmIdentifierOwned,
) -> Result<SignerInfo> {
    let tbs = cert.x509().tbs_certificate();
    Ok(SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: tbs.issuer().clone(),
            serial_number: tbs.serial_number().clone(),
        }),
        digest_alg: alg(digest.oid()),
        signed_attrs: Some(Attributes::from_der(signed_attrs_der)?),
        signature_algorithm: sig_alg,
        signature: OctetString::new(signature)?,
        unsigned_attrs: None,
    })
}

fn certificate_set(chain: &[Certificate], only_signing: bool) -> Result<CertificateSet> {
    let mut set = SetOfVec::new();
    let certs = if only_signing { &chain[..1] } else { chain };
    for c in certs {
        let choice = CertificateChoices::Certificate(c.x509().clone());
        if !set.iter().any(|x| x == &choice) {
            set.insert(choice)?;
        }
    }
    Ok(CertificateSet(set))
}

fn encode_content_info(sd: &SignedData) -> Result<Vec<u8>> {
    let ci = ContentInfo {
        content_type: oids::ID_SIGNED_DATA,
        content: Any::encode_from(sd)?,
    };
    Ok(ci.to_der()?)
}

/// Parses a CAdES/CMS SignedData.
pub fn parse_signed_data(signature: &[u8]) -> Result<SignedData> {
    let ci = ContentInfo::from_der(signature)
        .map_err(|e| Error::InvalidSignature(format!("no es una firma CMS valida: {e}")))?;
    if ci.content_type != oids::ID_SIGNED_DATA {
        return Err(Error::InvalidSignature(
            "el ContentInfo no es SignedData".into(),
        ));
    }
    ci.content
        .decode_as::<SignedData>()
        .map_err(|e| Error::InvalidSignature(format!("SignedData invalido: {e}")))
}

/// `true` when the data is a CAdES signature (SignedData whose signers all carry a
/// signingCertificate or signingCertificateV2 attribute), like `CAdESValidator`.
pub fn is_cades(data: &[u8]) -> bool {
    let Ok(sd) = parse_signed_data(data) else {
        return false;
    };
    !sd.signer_infos.0.is_empty()
        && sd.signer_infos.0.iter().all(|si| {
            si.signed_attrs.as_ref().is_some_and(|attrs| {
                attrs.iter().any(|a| {
                    a.oid == oids::SIGNING_CERTIFICATE || a.oid == oids::SIGNING_CERTIFICATE_V2
                })
            })
        })
}

/// Embedded content of an implicit signature, if any.
pub fn embedded_content(sd: &SignedData) -> Option<Vec<u8>> {
    let any = sd.encap_content_info.econtent.as_ref()?;
    any.decode_as::<OctetString>()
        .ok()
        .map(|o| o.as_bytes().to_vec())
}

// ---------------------------------------------------------------------------------------------
// Sign
// ---------------------------------------------------------------------------------------------

/// Resolves the message digest of the data (or the precalculated hash).
fn message_digest(data: &[u8], digest: DigestAlgorithm, cfg: &CadesConfig) -> Result<Vec<u8>> {
    match cfg.precalculated {
        Some(pre) if pre != digest => Err(Error::InvalidParameter(format!(
            "El algoritmo de la huella precalculada ({}) no coincide con el de firma ({})",
            pre.name(),
            digest.name()
        ))),
        Some(_) => Ok(data.to_vec()),
        None => Ok(digest.digest(data)),
    }
}

pub fn presign_sign(
    data: &[u8],
    chain: &[Certificate],
    algo: SignatureAlgorithm,
    params: &ExtraParams,
    signing_time: time::OffsetDateTime,
) -> Result<PreSignItem> {
    let cfg = CadesConfig::from_params(params, algo.digest, Some(data))?;
    let md = message_digest(data, algo.digest, &cfg)?;
    let attrs = attributes::signed_attributes(
        &chain[0],
        algo.digest,
        &md,
        &cfg,
        if cfg.precalculated.is_some() {
            None
        } else {
            Some(data)
        },
        SignerKind::Data,
        signing_time,
        cfg.include_signing_time,
        cfg.include_content_hint,
    )?;
    Ok(PreSignItem {
        signed_attributes: attrs,
    })
}

pub fn postsign_sign(
    data: &[u8],
    chain: &[Certificate],
    algo: SignatureAlgorithm,
    params: &ExtraParams,
    pre: &PreSignItem,
    pkcs1: &[u8],
) -> Result<Vec<u8>> {
    let cfg = CadesConfig::from_params(params, algo.digest, Some(data))?;
    let si = build_signer_info(
        &chain[0],
        algo.digest,
        &pre.signed_attributes,
        pkcs1,
        signature_alg_id(algo, false),
    )?;
    let econtent = if cfg.implicit {
        Some(Any::new(Tag::OctetString, data)?)
    } else {
        None
    };
    let mut digest_algorithms = SetOfVec::new();
    digest_algorithms.insert(alg(algo.digest.oid()))?;
    let mut signer_infos = SetOfVec::new();
    signer_infos.insert(si)?;
    let sd = SignedData {
        version: CmsVersion::V1,
        digest_algorithms,
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: oids::ID_DATA,
            econtent,
        },
        certificates: Some(certificate_set(
            chain,
            cfg.include_only_signing_certificate,
        )?),
        crls: None,
        signer_infos: SignerInfos(signer_infos),
    };
    encode_content_info(&sd)
}

pub fn sign(
    data: &[u8],
    key: &dyn SignerKey,
    algo: SignatureAlgorithm,
    params: &ExtraParams,
) -> Result<Vec<u8>> {
    let algo = algo.with_key(key.key_algorithm()?);
    let chain = key.certificate_chain();
    let pre = presign_sign(data, chain, algo, params, now())?;
    let pk1 = key.sign(algo.digest, &pre.signed_attributes)?;
    postsign_sign(data, chain, algo, params, &pre, &pk1)
}

// ---------------------------------------------------------------------------------------------
// Cosign
// ---------------------------------------------------------------------------------------------

/// Finds the message digest for a cosignature when the data is not available: reuse the
/// messageDigest of an existing signer that used the same digest algorithm.
fn existing_message_digest(sd: &SignedData, digest: DigestAlgorithm) -> Option<Vec<u8>> {
    sd.signer_infos.0.iter().find_map(|si| {
        if si.digest_alg.oid != digest.oid() {
            return None;
        }
        si.signed_attrs
            .as_ref()?
            .iter()
            .find(|a| a.oid == oids::MESSAGE_DIGEST)
            .and_then(|a| {
                a.values
                    .iter()
                    .next()?
                    .decode_as::<OctetString>()
                    .ok()
                    .map(|o| o.as_bytes().to_vec())
            })
    })
}

/// Content hints of previous signers are reused for cosignatures (like the original).
fn inherit_content_hint(sd: &SignedData, params: &ExtraParams) -> ExtraParams {
    let mut p = params.clone();
    if p.contains("contentTypeOid") || p.contains("contentDescription") {
        return p;
    }
    for si in sd.signer_infos.0.iter() {
        let Some(attrs) = &si.signed_attrs else {
            continue;
        };
        let Some(hint) = attrs.iter().find(|a| a.oid == oids::CONTENT_HINT) else {
            continue;
        };
        let Some(value) = hint.values.iter().next() else {
            continue;
        };
        if let Ok(bytes) = value.to_der() {
            if let Some((desc, oid)) = parse_content_hint(&bytes) {
                p.set("contentTypeOid", oid);
                if let Some(d) = desc {
                    p.set("contentDescription", d);
                }
                return p;
            }
        }
    }
    p
}

fn parse_content_hint(der_bytes: &[u8]) -> Option<(Option<String>, String)> {
    let (_, hl, _) = crate::asn1::read_header(der_bytes)?;
    let mut rest = &der_bytes[hl..];
    let mut desc = None;
    let mut oid = None;
    while !rest.is_empty() {
        let (tag, h, l) = crate::asn1::read_header(rest)?;
        let content = rest.get(h..h + l)?;
        match tag {
            0x0c => desc = Some(String::from_utf8_lossy(content).into_owned()),
            0x06 => {
                oid = const_oid::ObjectIdentifier::from_bytes(content)
                    .ok()
                    .map(|o| o.to_string())
            }
            _ => {}
        }
        rest = &rest[h + l..];
    }
    Some((desc, oid?))
}

pub fn presign_cosign(
    signature: &[u8],
    data: Option<&[u8]>,
    chain: &[Certificate],
    algo: SignatureAlgorithm,
    params: &ExtraParams,
    signing_time: time::OffsetDateTime,
) -> Result<PreSignItem> {
    let sd = parse_signed_data(signature)?;
    let embedded = embedded_content(&sd);
    let content = data.map(<[u8]>::to_vec).or(embedded);
    let params = inherit_content_hint(&sd, params);
    let cfg = CadesConfig::from_params(&params, algo.digest, content.as_deref())?;
    let md = match (&content, cfg.precalculated) {
        (Some(d), _) => message_digest(d, algo.digest, &cfg)?,
        (None, _) => existing_message_digest(&sd, algo.digest).ok_or_else(|| {
            Error::InvalidData(
                "No se puede cofirmar sin los datos si ningun firmante uso el mismo algoritmo de huella".into(),
            )
        })?,
    };
    let attrs = attributes::signed_attributes(
        &chain[0],
        algo.digest,
        &md,
        &cfg,
        content.as_deref(),
        SignerKind::Data,
        signing_time,
        cfg.include_signing_time,
        cfg.include_content_hint,
    )?;
    Ok(PreSignItem {
        signed_attributes: attrs,
    })
}

pub fn postsign_cosign(
    signature: &[u8],
    chain: &[Certificate],
    algo: SignatureAlgorithm,
    params: &ExtraParams,
    pre: &PreSignItem,
    pkcs1: &[u8],
) -> Result<Vec<u8>> {
    let mut sd = parse_signed_data(signature)?;
    let cfg = CadesConfig::from_params(params, algo.digest, None)?;
    let si = build_signer_info(
        &chain[0],
        algo.digest,
        &pre.signed_attributes,
        pkcs1,
        signature_alg_id(algo, true),
    )?;
    let da = alg(algo.digest.oid());
    if !sd.digest_algorithms.iter().any(|d| d.oid == da.oid) {
        sd.digest_algorithms.insert(da)?;
    }
    add_certificates(&mut sd, chain, cfg.include_only_signing_certificate)?;
    sd.signer_infos.0.insert(si)?;
    encode_content_info(&sd)
}

fn add_certificates(sd: &mut SignedData, chain: &[Certificate], only_signing: bool) -> Result<()> {
    let mut set = sd.certificates.take().map(|c| c.0).unwrap_or_default();
    let certs = if only_signing { &chain[..1] } else { chain };
    for c in certs {
        let choice = CertificateChoices::Certificate(c.x509().clone());
        if !set.iter().any(|x| x == &choice) {
            set.insert(choice)?;
        }
    }
    sd.certificates = Some(CertificateSet(set));
    Ok(())
}

pub fn cosign(
    signature: &[u8],
    data: Option<&[u8]>,
    key: &dyn SignerKey,
    algo: SignatureAlgorithm,
    params: &ExtraParams,
) -> Result<Vec<u8>> {
    let algo = algo.with_key(key.key_algorithm()?);
    let chain = key.certificate_chain();
    let pre = presign_cosign(signature, data, chain, algo, params, now())?;
    let pk1 = key.sign(algo.digest, &pre.signed_attributes)?;
    postsign_cosign(signature, chain, algo, params, &pre, &pk1)
}

// ---------------------------------------------------------------------------------------------
// Countersign
// ---------------------------------------------------------------------------------------------

fn counter_signatures(si: &SignerInfo) -> Vec<SignerInfo> {
    let Some(attrs) = &si.unsigned_attrs else {
        return Vec::new();
    };
    attrs
        .iter()
        .filter(|a| a.oid == oids::COUNTER_SIGNATURE)
        .flat_map(|a| {
            a.values
                .iter()
                .filter_map(|v| v.decode_as::<SignerInfo>().ok())
        })
        .collect()
}

/// Visits the signer tree depth-first (children before the node, like the original) and
/// returns the signature values of the nodes to countersign.
fn collect_targets(si: &SignerInfo, target: CounterSignTarget, out: &mut Vec<Vec<u8>>) {
    let children = counter_signatures(si);
    for c in &children {
        collect_targets(c, target, out);
    }
    if target == CounterSignTarget::Tree
        || (target == CounterSignTarget::Leafs && children.is_empty())
    {
        out.push(si.signature.as_bytes().to_vec());
    }
}

fn check_target(target: CounterSignTarget) -> Result<()> {
    match target {
        CounterSignTarget::Tree | CounterSignTarget::Leafs => Ok(()),
        _ => Err(Error::UnsupportedOperation(
            "CAdES solo permite contrafirmar el arbol completo o las hojas".into(),
        )),
    }
}

pub fn presign_countersign(
    signature: &[u8],
    target: CounterSignTarget,
    chain: &[Certificate],
    algo: SignatureAlgorithm,
    params: &ExtraParams,
    signing_time: time::OffsetDateTime,
) -> Result<Vec<PreSignItem>> {
    check_target(target)?;
    let sd = parse_signed_data(signature)?;
    let cfg = CadesConfig::from_params(params, algo.digest, None)?;
    let mut targets = Vec::new();
    for si in sd.signer_infos.0.iter() {
        collect_targets(si, target, &mut targets);
    }
    targets
        .iter()
        .map(|sig_value| {
            let md = algo.digest.digest(sig_value);
            let attrs = attributes::signed_attributes(
                &chain[0],
                algo.digest,
                &md,
                &cfg,
                None,
                SignerKind::CounterSignature,
                signing_time,
                cfg.include_signing_time,
                cfg.include_content_hint,
            )?;
            Ok(PreSignItem {
                signed_attributes: attrs,
            })
        })
        .collect()
}

struct CounterSignState<'a> {
    target: CounterSignTarget,
    chain: &'a [Certificate],
    algo: SignatureAlgorithm,
    items: std::slice::Iter<'a, (PreSignItem, Vec<u8>)>,
}

fn countersign_node(si: &SignerInfo, st: &mut CounterSignState<'_>) -> Result<SignerInfo> {
    let mut new_children = Vec::new();
    let mut other_attrs = Vec::new();
    let mut is_leaf = true;
    if let Some(attrs) = &si.unsigned_attrs {
        for a in attrs.iter() {
            if a.oid == oids::COUNTER_SIGNATURE {
                is_leaf = false;
                for v in a.values.iter() {
                    let child = v.decode_as::<SignerInfo>()?;
                    new_children.push(countersign_node(&child, st)?);
                }
            } else {
                other_attrs.push(a.clone());
            }
        }
    }
    if st.target == CounterSignTarget::Tree || (st.target == CounterSignTarget::Leafs && is_leaf) {
        let (pre, pk1) = st.items.next().ok_or_else(|| {
            Error::InvalidData("faltan firmas PKCS#1 para las contrafirmas".into())
        })?;
        new_children.push(build_signer_info(
            &st.chain[0],
            st.algo.digest,
            &pre.signed_attributes,
            pk1,
            signature_alg_id(st.algo, true),
        )?);
    }
    let mut unsigned: Vec<Attribute> = other_attrs;
    let mut values = SetOfVec::new();
    for c in new_children {
        values.insert(Any::encode_from(&c)?)?;
    }
    unsigned.push(Attribute {
        oid: oids::COUNTER_SIGNATURE,
        values,
    });
    let mut set = SetOfVec::new();
    for a in unsigned {
        set.insert(a)?;
    }
    let mut out = si.clone();
    out.unsigned_attrs = Some(set);
    Ok(out)
}

pub fn postsign_countersign(
    signature: &[u8],
    target: CounterSignTarget,
    chain: &[Certificate],
    algo: SignatureAlgorithm,
    params: &ExtraParams,
    signed: &[(PreSignItem, Vec<u8>)],
) -> Result<Vec<u8>> {
    check_target(target)?;
    let mut sd = parse_signed_data(signature)?;
    let cfg = CadesConfig::from_params(params, algo.digest, None)?;
    let mut st = CounterSignState {
        target,
        chain,
        algo,
        items: signed.iter(),
    };
    let mut new_infos = SetOfVec::new();
    for si in sd.signer_infos.0.iter() {
        new_infos.insert(countersign_node(si, &mut st)?)?;
    }
    sd.signer_infos = SignerInfos(new_infos);
    let da = alg(algo.digest.oid());
    if !sd.digest_algorithms.iter().any(|d| d.oid == da.oid) {
        sd.digest_algorithms.insert(da)?;
    }
    add_certificates(&mut sd, chain, cfg.include_only_signing_certificate)?;
    encode_content_info(&sd)
}

pub fn countersign(
    signature: &[u8],
    target: CounterSignTarget,
    key: &dyn SignerKey,
    algo: SignatureAlgorithm,
    params: &ExtraParams,
) -> Result<Vec<u8>> {
    let algo = algo.with_key(key.key_algorithm()?);
    let chain = key.certificate_chain();
    let items = presign_countersign(signature, target, chain, algo, params, now())?;
    let signed: Vec<(PreSignItem, Vec<u8>)> = items
        .into_iter()
        .map(|p| {
            let s = key.sign(algo.digest, &p.signed_attributes)?;
            Ok((p, s))
        })
        .collect::<Result<_>>()?;
    postsign_countersign(signature, target, chain, algo, params, &signed)
}

// ---------------------------------------------------------------------------------------------
// Building blocks for formats embedding CAdES (PAdES)
// ---------------------------------------------------------------------------------------------

/// Signed attributes for a CMS embedded in a PDF: no signingTime (the time is in /M) and no
/// contentHints, like `PAdESTriPhaseSigner.preSign`.
pub fn embedded_signed_attributes(
    cert: &Certificate,
    digest: DigestAlgorithm,
    message_digest: &[u8],
    params: &ExtraParams,
) -> Result<Vec<u8>> {
    let cfg = CadesConfig::from_params(params, digest, None)?;
    attributes::signed_attributes(
        cert,
        digest,
        message_digest,
        &cfg,
        None,
        SignerKind::Data,
        now(),
        false,
        false,
    )
}

/// Assembles a detached SignedData from signed attributes and their PKCS#1 signature.
pub fn assemble_detached(
    chain: &[Certificate],
    algo: SignatureAlgorithm,
    signed_attributes: &[u8],
    pkcs1: &[u8],
    params: &ExtraParams,
) -> Result<Vec<u8>> {
    let only = params.get_bool_or("includeOnlySignningCertificate", false);
    let si = build_signer_info(
        &chain[0],
        algo.digest,
        signed_attributes,
        pkcs1,
        signature_alg_id(algo, false),
    )?;
    let mut digest_algorithms = SetOfVec::new();
    digest_algorithms.insert(alg(algo.digest.oid()))?;
    let mut signer_infos = SetOfVec::new();
    signer_infos.insert(si)?;
    let sd = SignedData {
        version: CmsVersion::V1,
        digest_algorithms,
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: oids::ID_DATA,
            econtent: None,
        },
        certificates: Some(certificate_set(chain, only)?),
        crls: None,
        signer_infos: SignerInfos(signer_infos),
    };
    encode_content_info(&sd)
}
