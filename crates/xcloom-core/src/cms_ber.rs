//! CMS `SignedData` (RFC 5652) decoded in BER, with `eContent` read as an OCTET STRING in every
//! BER form.
//!
//! Apple's `CMSEncoder` writes provisioning profiles and RFC 3161 timestamp tokens in BER, so
//! these are read with `der` in BER mode (`EncodingRules::Ber`). [`SignedDataBer`] has the same
//! fields as `cms::signed_data::SignedData`, except that `eContent` decodes through
//! [`OctetPayload`]: `cms` keeps it as `Any`, which drops the constructed bit of a BER
//! constructed OCTET STRING.

use anyhow::{bail, Context, Result};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::revocation::RevocationInfoChoices;
use cms::signed_data::{CertificateSet, DigestAlgorithmIdentifiers, SignerInfos};
use const_oid::db::rfc5911;
use der::asn1::{ObjectIdentifier, OctetString, OctetStringRef};
use der::{
    Decode, EncodeValue, EncodingRules, FixedTag, Header, Length, Reader, Sequence, Tag, Writer,
};

/// `SignedData` whose `encapContentInfo.eContent` keeps its content octets in any BER form.
#[derive(Sequence)]
pub struct SignedDataBer {
    pub version: CmsVersion,
    pub digest_algorithms: DigestAlgorithmIdentifiers,
    pub encap_content_info: EncapsulatedContentBer,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    pub certificates: Option<CertificateSet>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub crls: Option<RevocationInfoChoices>,
    pub signer_infos: SignerInfos,
}

#[derive(Sequence)]
pub struct EncapsulatedContentBer {
    pub econtent_type: ObjectIdentifier,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    pub econtent: Option<OctetPayload>,
}

/// Content octets of an OCTET STRING in any BER form. `der` reassembles primitive and
/// indefinite-length constructed strings; a definite-length constructed string (which `der`
/// declines, RustCrypto/formats#779) is reassembled here from its primitive segments.
pub struct OctetPayload(pub Vec<u8>);

impl FixedTag for OctetPayload {
    const TAG: Tag = Tag::OctetString;
}

/// Encodes as a primitive OCTET STRING; required by the `Sequence` derive.
impl EncodeValue for OctetPayload {
    fn value_len(&self) -> der::Result<Length> {
        OctetStringRef::new(&self.0)?.value_len()
    }

    fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
        OctetStringRef::new(&self.0)?.encode_value(writer)
    }
}

impl<'a> Decode<'a> for OctetPayload {
    type Error = der::Error;

    fn decode<R: Reader<'a>>(reader: &mut R) -> der::Result<Self> {
        let header = Header::peek(reader)?;
        header.tag().assert_eq(Tag::OctetString)?;
        let mut probe = reader.clone();
        match OctetString::decode(&mut probe) {
            Ok(os) => {
                *reader = probe;
                Ok(Self(os.into_bytes().into_vec()))
            }
            Err(e)
                if header.is_constructed()
                    && matches!(e.kind(), der::ErrorKind::Noncanonical { .. }) =>
            {
                let header = Header::decode(reader)?;
                reader.read_nested(header.length(), |r| {
                    let mut out = Vec::new();
                    while !r.is_finished() {
                        if Header::peek(r)?.is_constructed() {
                            return Err(r.error(der::ErrorKind::Noncanonical {
                                tag: Tag::OctetString,
                            }));
                        }
                        out.extend_from_slice(OctetString::decode(r)?.as_bytes());
                    }
                    Ok(Self(out))
                })
            }
            Err(e) => Err(e),
        }
    }
}

/// Decode a BER `ContentInfo` holding `SignedData`.
pub fn decode_signed_data_ber(bytes: &[u8]) -> Result<SignedDataBer> {
    let ci = ContentInfo::from_ber(bytes).map_err(asn1_err)?;
    if ci.content_type != rfc5911::ID_SIGNED_DATA {
        bail!("CMS ContentInfo OID is not pkcs7-signedData");
    }
    ci.content
        .decode_as_encoding::<SignedDataBer>(EncodingRules::Ber)
        .map_err(asn1_err)
        .context("decoding CMS SignedData")
}

/// The encapsulated content (`eContent`) of a BER `ContentInfo` holding `SignedData`, such as
/// the property list inside a `.mobileprovision`. The signature is not checked.
pub fn signed_content(bytes: &[u8]) -> Result<Vec<u8>> {
    let sd = decode_signed_data_ber(bytes)?;
    sd.encap_content_info
        .econtent
        .map(|payload| payload.0)
        .context("CMS SignedData has no encapsulated content")
}

fn asn1_err(e: der::Error) -> anyhow::Error {
    anyhow::anyhow!("ASN.1: {e}")
}
