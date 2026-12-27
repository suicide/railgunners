//! Shareable Railgun viewing key import/export.

use core::fmt;

use railgunners_types::{
    PackedSpendingPublicKey, ShareableViewingKeyData, SpendingPublicKey, ViewingPrivateKey,
};
use serde::{Deserialize, Serialize};

use crate::crypto::{CryptoError, babyjubjub};

/// Error returned when a shareable viewing key payload is malformed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ShareableViewingKeyError {
    /// The payload is not valid hexadecimal.
    InvalidHex,
    /// The payload is not valid `MessagePack` for the canonical schema.
    InvalidMessagePack,
    /// The viewing private key field is not exactly 32 bytes long.
    InvalidViewingPrivateKeyLength(usize),
    /// The packed spending public key field is not exactly 32 bytes long.
    InvalidPackedSpendingPublicKeyLength(usize),
    /// The packed spending public key does not decode to a valid `BabyJubJub` point.
    InvalidPackedSpendingPublicKey,
    /// The spending public key cannot be represented as a valid `BabyJubJub` point.
    InvalidSpendingPublicKey,
}

impl fmt::Display for ShareableViewingKeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHex => formatter.write_str("invalid shareable viewing key hex payload"),
            Self::InvalidMessagePack => {
                formatter.write_str("invalid shareable viewing key MessagePack payload")
            }
            Self::InvalidViewingPrivateKeyLength(length) => write!(
                formatter,
                "invalid viewing private key field length: expected 32 bytes or 64 hex characters, got {length}"
            ),
            Self::InvalidPackedSpendingPublicKeyLength(length) => write!(
                formatter,
                "invalid packed spending public key field length: expected 32 bytes or 64 hex characters, got {length}"
            ),
            Self::InvalidPackedSpendingPublicKey => {
                formatter.write_str("invalid packed spending public key")
            }
            Self::InvalidSpendingPublicKey => {
                formatter.write_str("invalid spending public key coordinates")
            }
        }
    }
}

impl std::error::Error for ShareableViewingKeyError {}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShareableViewingKeyPayload {
    #[serde(rename = "vpriv")]
    viewing_private_key: ShareableViewingKeyField,
    #[serde(rename = "spub")]
    packed_spending_public_key: ShareableViewingKeyField,
}

#[derive(Debug)]
enum ShareableViewingKeyField {
    Bytes(Vec<u8>),
    Hex(String),
}

impl Serialize for ShareableViewingKeyField {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::Bytes(bytes) => serializer.serialize_bytes(bytes),
            Self::Hex(hex) => serializer.serialize_str(hex),
        }
    }
}

impl<'de> Deserialize<'de> for ShareableViewingKeyField {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct FieldVisitor;

        impl serde::de::Visitor<'_> for FieldVisitor {
            type Value = ShareableViewingKeyField;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a byte string or hexadecimal string")
            }

            fn visit_bytes<E>(self, value: &[u8]) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(ShareableViewingKeyField::Bytes(value.to_vec()))
            }

            fn visit_byte_buf<E>(self, value: Vec<u8>) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(ShareableViewingKeyField::Bytes(value))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(ShareableViewingKeyField::Hex(value.to_owned()))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(ShareableViewingKeyField::Hex(value))
            }
        }

        deserializer.deserialize_any(FieldVisitor)
    }
}

const KEY_FIELD_LENGTH: usize = 32;
const KEY_FIELD_HEX_LENGTH: usize = KEY_FIELD_LENGTH * 2;

fn decode_key_field(
    field: ShareableViewingKeyField,
    length_error: fn(usize) -> ShareableViewingKeyError,
) -> Result<[u8; KEY_FIELD_LENGTH], ShareableViewingKeyError> {
    let bytes = match field {
        ShareableViewingKeyField::Bytes(bytes) => bytes,
        ShareableViewingKeyField::Hex(hex) => {
            if hex.len() != KEY_FIELD_HEX_LENGTH {
                return Err(length_error(hex.len()));
            }
            decode_hex(&hex)?
        }
    };
    bytes.try_into().map_err(|bytes: Vec<u8>| length_error(bytes.len()))
}

impl From<CryptoError> for ShareableViewingKeyError {
    fn from(value: CryptoError) -> Self {
        match value {
            CryptoError::InvalidPackedSpendingPublicKey => Self::InvalidPackedSpendingPublicKey,
            CryptoError::InvalidSpendingPublicKey => Self::InvalidSpendingPublicKey,
            CryptoError::InvalidFieldElement | CryptoError::DerivationFailure => {
                Self::InvalidPackedSpendingPublicKey
            }
        }
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let high = byte >> 4;
        let low = byte & 0x0F;
        encoded.push(char::from(if high < 10 { b'0' + high } else { b'a' + (high - 10) }));
        encoded.push(char::from(if low < 10 { b'0' + low } else { b'a' + (low - 10) }));
    }
    encoded
}

fn decode_hex(value: &str) -> Result<Vec<u8>, ShareableViewingKeyError> {
    let bytes = value.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(ShareableViewingKeyError::InvalidHex);
    }

    let mut decoded = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let high = char::from(pair[0]).to_digit(16).ok_or(ShareableViewingKeyError::InvalidHex)?;
        let low = char::from(pair[1]).to_digit(16).ok_or(ShareableViewingKeyError::InvalidHex)?;
        decoded.push(
            u8::try_from((high << 4) | low).map_err(|_| ShareableViewingKeyError::InvalidHex)?,
        );
    }

    Ok(decoded)
}

/// Packs a spending public key into its canonical 32-byte `BabyJubJub` encoding.
///
/// # Errors
///
/// Returns an error if the public-key coordinates are not valid `BabyJubJub` field
/// elements.
pub fn pack_spending_public_key(
    spending_public_key: &SpendingPublicKey,
) -> Result<PackedSpendingPublicKey, ShareableViewingKeyError> {
    babyjubjub::pack_spending_public_key(spending_public_key).map_err(Into::into)
}

/// Unpacks a canonical 32-byte `BabyJubJub` spending public key.
///
/// # Errors
///
/// Returns an error if the packed point is invalid.
pub fn unpack_spending_public_key(
    packed_spending_public_key: &PackedSpendingPublicKey,
) -> Result<SpendingPublicKey, ShareableViewingKeyError> {
    babyjubjub::unpack_spending_public_key(packed_spending_public_key).map_err(Into::into)
}

/// Encodes a shareable viewing key payload as lowercase hexadecimal `MessagePack`.
///
/// The `vpriv` and `spub` fields are 64-character lowercase hexadecimal strings,
/// matching the community SDK's `generateShareableViewingKey` output.
///
/// # Errors
///
/// Returns an error if `MessagePack` serialization fails unexpectedly.
pub fn encode_shareable_viewing_key(
    payload: &ShareableViewingKeyData,
) -> Result<String, ShareableViewingKeyError> {
    let payload = ShareableViewingKeyPayload {
        viewing_private_key: ShareableViewingKeyField::Hex(encode_hex(
            payload.viewing_private_key().as_bytes(),
        )),
        packed_spending_public_key: ShareableViewingKeyField::Hex(encode_hex(
            payload.packed_spending_public_key().as_bytes(),
        )),
    };
    let bytes = rmp_serde::to_vec_named(&payload)
        .map_err(|_| ShareableViewingKeyError::InvalidMessagePack)?;
    Ok(encode_hex(&bytes))
}

/// Decodes a shareable viewing key payload from lowercase hexadecimal `MessagePack`.
///
/// Each key field accepts either the community SDK's 64-character hexadecimal
/// string encoding or the legacy raw 32-byte encoding.
///
/// # Errors
///
/// Returns an error if the payload is not valid hex, `MessagePack`, or contains invalid
/// key field data.
pub fn decode_shareable_viewing_key(
    payload: &str,
) -> Result<ShareableViewingKeyData, ShareableViewingKeyError> {
    let bytes = decode_hex(payload)?;
    let payload: ShareableViewingKeyPayload =
        rmp_serde::from_slice(&bytes).map_err(|_| ShareableViewingKeyError::InvalidMessagePack)?;
    let viewing_private_key = decode_key_field(
        payload.viewing_private_key,
        ShareableViewingKeyError::InvalidViewingPrivateKeyLength,
    )?;
    let packed_spending_public_key = decode_key_field(
        payload.packed_spending_public_key,
        ShareableViewingKeyError::InvalidPackedSpendingPublicKeyLength,
    )?;
    let viewing_private_key = ViewingPrivateKey::new(viewing_private_key);
    let packed_spending_public_key = PackedSpendingPublicKey::new(packed_spending_public_key);
    unpack_spending_public_key(&packed_spending_public_key)?;

    Ok(ShareableViewingKeyData::new(viewing_private_key, packed_spending_public_key))
}

#[cfg(test)]
mod tests {
    use super::{
        ShareableViewingKeyError, ShareableViewingKeyField, ShareableViewingKeyPayload,
        decode_shareable_viewing_key, encode_shareable_viewing_key, pack_spending_public_key,
        unpack_spending_public_key,
    };
    use crate::{
        derive_master_public_key, derive_nullifying_key, derive_spending_public_key,
        derive_viewing_public_key, encode_railgun_address,
    };
    use railgunners_types::{
        ChainScope, PackedSpendingPublicKey, ShareableViewingKeyData, SpendingPrivateKey,
        ViewingPrivateKey,
    };
    use serde::Serialize;
    use serde_bytes::ByteBuf;

    const COMMUNITY_SHAREABLE_VIEWING_KEY: &str = "82a57670726976d94039646134623466306235343933613662613366376466303631316333653038343266376532626233643634306633313362323335663162373563316438306239a473707562d94030346164336335393738653064646561373030613336393932313861333461616336663736303437646661656131323966643530313464636338306534333961";
    const LEGACY_RAW_SHAREABLE_VIEWING_KEY: &str = "82a57670726976c4209da4b4f0b5493a6ba3f7df0611c3e0842f7e2bb3d640f313b235f1b75c1d80b9a473707562c42004ad3c5978e0ddea700a3699218a34aac6f76047dfaea129fd5014dcc80e439a";
    const COMMUNITY_VIEWING_PRIVATE_KEY: &str =
        "9da4b4f0b5493a6ba3f7df0611c3e0842f7e2bb3d640f313b235f1b75c1d80b9";
    const COMMUNITY_PACKED_SPENDING_PUBLIC_KEY: &str =
        "04ad3c5978e0ddea700a3699218a34aac6f76047dfaea129fd5014dcc80e439a";
    const COMMUNITY_EXPECTED_ADDRESS: &str = "0zk1qyk9nn28x0u3rwn5pknglda68wrn7gw6anjw8gg94mcj6eq5u48tlrv7j6fe3z53lama02nutwtcqc979wnce0qwly4y7w4rls5cq040g7z8eagshxrw5ajy990";

    #[derive(Serialize)]
    struct FieldPayload<V, S> {
        #[serde(rename = "vpriv")]
        viewing_private_key: V,
        #[serde(rename = "spub")]
        packed_spending_public_key: S,
    }

    fn encode_fields<V: Serialize, S: Serialize>(viewing_private_key: V, spub: S) -> String {
        hex_encode(
            &rmp_serde::to_vec_named(&FieldPayload {
                viewing_private_key,
                packed_spending_public_key: spub,
            })
            .unwrap_or_else(|_| panic!("test payload serialization should succeed")),
        )
    }

    fn address_for_payload(payload: &ShareableViewingKeyData) -> String {
        let spending_public_key = unpack_spending_public_key(payload.packed_spending_public_key())
            .unwrap_or_else(|_| panic!("spending public key unpacking should succeed"));
        let viewing_public_key = derive_viewing_public_key(payload.viewing_private_key());
        let nullifying_key = derive_nullifying_key(payload.viewing_private_key())
            .unwrap_or_else(|_| panic!("nullifying key derivation should succeed"));
        let master_public_key = derive_master_public_key(&spending_public_key, &nullifying_key)
            .unwrap_or_else(|_| panic!("master public key derivation should succeed"));
        encode_railgun_address(1, &master_public_key, ChainScope::AllChains, &viewing_public_key)
            .unwrap_or_else(|_| panic!("address encoding should succeed"))
            .as_str()
            .to_owned()
    }

    #[test]
    fn round_trips_shareable_viewing_key_payload() {
        let viewing_private_key = ViewingPrivateKey::new(hex_array::<32>(
            "67d7d19d00e6e3b3517fe68ac46505dd207df6e8fe3aa06ba3face352e7599ef",
        ));
        let spending_public_key = derive_spending_public_key(&SpendingPrivateKey::new(
            hex_array::<32>("67d7d19d00e6e3b3517fe68ac46505dd207df6e8fe3aa06ba3face352e7599ef"),
        ))
        .unwrap_or_else(|_| panic!("spending public key derivation should succeed"));
        let packed_spending_public_key = pack_spending_public_key(&spending_public_key)
            .unwrap_or_else(|_| panic!("spending public key packing should succeed"));
        let payload = ShareableViewingKeyData::new(viewing_private_key, packed_spending_public_key);
        let encoded = encode_shareable_viewing_key(&payload)
            .unwrap_or_else(|_| panic!("shareable viewing key encoding should succeed"));
        let decoded = decode_shareable_viewing_key(&encoded)
            .unwrap_or_else(|_| panic!("shareable viewing key decoding should succeed"));

        assert_eq!(decoded, payload);
        assert_eq!(encoded, encoded.to_lowercase());
    }

    #[test]
    fn rejects_payload_with_renamed_fields() {
        #[derive(Serialize)]
        struct RenamedPayload {
            #[serde(rename = "viewingPrivateKey")]
            viewing_private_key: ByteBuf,
            #[serde(rename = "spendingPublicKey")]
            spending_public_key: ByteBuf,
        }

        let bytes = rmp_serde::to_vec_named(&RenamedPayload {
            viewing_private_key: ByteBuf::from(vec![7_u8; 32]),
            spending_public_key: ByteBuf::from(vec![8_u8; 32]),
        })
        .unwrap_or_else(|_| panic!("renamed payload serialization should succeed"));

        let error = expect_err(
            decode_shareable_viewing_key(&hex_encode(&bytes)),
            "renamed payload should fail",
        );

        assert_eq!(error, ShareableViewingKeyError::InvalidMessagePack);
    }

    #[test]
    fn rejects_invalid_hex_payload() {
        let error = expect_err(decode_shareable_viewing_key("not-hex"), "invalid hex should fail");

        assert_eq!(error, ShareableViewingKeyError::InvalidHex);
    }

    #[test]
    fn rejects_invalid_packed_spending_public_key() {
        let payload = ShareableViewingKeyPayload {
            viewing_private_key: ShareableViewingKeyField::Bytes(vec![7_u8; 32]),
            packed_spending_public_key: ShareableViewingKeyField::Bytes(vec![0xFF_u8; 32]),
        };
        let encoded = hex_encode(
            &rmp_serde::to_vec_named(&payload)
                .unwrap_or_else(|_| panic!("invalid-point payload serialization should succeed")),
        );
        let error =
            expect_err(decode_shareable_viewing_key(&encoded), "invalid packed key should fail");

        assert_eq!(error, ShareableViewingKeyError::InvalidPackedSpendingPublicKey);
    }

    #[test]
    fn rejects_malformed_messagepack_payload() {
        let error =
            expect_err(decode_shareable_viewing_key("c1"), "malformed MessagePack should fail");

        assert_eq!(error, ShareableViewingKeyError::InvalidMessagePack);
    }

    #[test]
    fn unpacked_payload_can_feed_view_only_derivations() {
        let viewing_private_key = ViewingPrivateKey::new(hex_array::<32>(
            "67d7d19d00e6e3b3517fe68ac46505dd207df6e8fe3aa06ba3face352e7599ef",
        ));
        let spending_public_key = derive_spending_public_key(&SpendingPrivateKey::new(
            hex_array::<32>("67d7d19d00e6e3b3517fe68ac46505dd207df6e8fe3aa06ba3face352e7599ef"),
        ))
        .unwrap_or_else(|_| panic!("spending public key derivation should succeed"));
        let packed_spending_public_key = pack_spending_public_key(&spending_public_key)
            .unwrap_or_else(|_| panic!("spending public key packing should succeed"));
        let payload = ShareableViewingKeyData::new(viewing_private_key, packed_spending_public_key);
        let decoded = decode_shareable_viewing_key(
            &encode_shareable_viewing_key(&payload)
                .unwrap_or_else(|_| panic!("shareable viewing key encoding should succeed")),
        )
        .unwrap_or_else(|_| panic!("shareable viewing key decoding should succeed"));
        let unpacked_spending_public_key =
            unpack_spending_public_key(decoded.packed_spending_public_key())
                .unwrap_or_else(|_| panic!("spending public key unpacking should succeed"));
        let nullifying_key = derive_nullifying_key(decoded.viewing_private_key())
            .unwrap_or_else(|_| panic!("nullifying key derivation should succeed"));
        let master_public_key =
            derive_master_public_key(&unpacked_spending_public_key, &nullifying_key)
                .unwrap_or_else(|_| panic!("master public key derivation should succeed"));

        assert_eq!(unpacked_spending_public_key, spending_public_key);
        assert_eq!(
            master_public_key.value().to_string(),
            "15607618471549356314064749634364841401625982784343012680230632021308514635691"
        );
    }

    #[test]
    fn packed_spending_public_key_round_trips() {
        let spending_public_key = derive_spending_public_key(&SpendingPrivateKey::new(
            hex_array::<32>("3428cfc939320328501174a4e76e869197ffc894b58dbf4d0e953c484d66cb5e"),
        ))
        .unwrap_or_else(|_| panic!("spending public key derivation should succeed"));
        let packed = pack_spending_public_key(&spending_public_key)
            .unwrap_or_else(|_| panic!("spending public key packing should succeed"));
        let unpacked = unpack_spending_public_key(&packed)
            .unwrap_or_else(|_| panic!("spending public key unpacking should succeed"));

        assert_eq!(unpacked, spending_public_key);
    }

    #[test]
    fn rejects_invalid_packed_spending_public_key_length() {
        let payload = ShareableViewingKeyPayload {
            viewing_private_key: ShareableViewingKeyField::Bytes(vec![7_u8; 32]),
            packed_spending_public_key: ShareableViewingKeyField::Bytes(vec![8_u8; 31]),
        };
        let encoded = hex_encode(
            &rmp_serde::to_vec_named(&payload)
                .unwrap_or_else(|_| panic!("invalid-length payload serialization should succeed")),
        );
        let error = expect_err(
            decode_shareable_viewing_key(&encoded),
            "invalid packed key length should fail",
        );

        assert_eq!(error, ShareableViewingKeyError::InvalidPackedSpendingPublicKeyLength(31));
    }

    #[test]
    fn rejects_invalid_viewing_private_key_length() {
        let payload = ShareableViewingKeyPayload {
            viewing_private_key: ShareableViewingKeyField::Bytes(vec![7_u8; 31]),
            packed_spending_public_key: ShareableViewingKeyField::Bytes(vec![8_u8; 32]),
        };
        let encoded = hex_encode(
            &rmp_serde::to_vec_named(&payload)
                .unwrap_or_else(|_| panic!("invalid-length payload serialization should succeed")),
        );
        let error = expect_err(
            decode_shareable_viewing_key(&encoded),
            "invalid viewing key length should fail",
        );

        assert_eq!(error, ShareableViewingKeyError::InvalidViewingPrivateKeyLength(31));
    }

    #[test]
    fn decodes_community_shareable_viewing_key_vector() {
        let expected_payload = ShareableViewingKeyData::new(
            ViewingPrivateKey::new(hex_array::<32>(COMMUNITY_VIEWING_PRIVATE_KEY)),
            PackedSpendingPublicKey::new(hex_array::<32>(COMMUNITY_PACKED_SPENDING_PUBLIC_KEY)),
        );
        let decoded = decode_shareable_viewing_key(COMMUNITY_SHAREABLE_VIEWING_KEY)
            .unwrap_or_else(|_| panic!("community shareable viewing key should decode"));
        let encoded = encode_shareable_viewing_key(&expected_payload)
            .unwrap_or_else(|_| panic!("shareable viewing key encoding should succeed"));

        assert_eq!(encoded, COMMUNITY_SHAREABLE_VIEWING_KEY);
        assert_eq!(decoded, expected_payload);
        assert_eq!(address_for_payload(&decoded), COMMUNITY_EXPECTED_ADDRESS);
    }

    #[test]
    fn decodes_legacy_raw_byte_shareable_viewing_key_vector() {
        let expected_payload = ShareableViewingKeyData::new(
            ViewingPrivateKey::new(hex_array::<32>(COMMUNITY_VIEWING_PRIVATE_KEY)),
            PackedSpendingPublicKey::new(hex_array::<32>(COMMUNITY_PACKED_SPENDING_PUBLIC_KEY)),
        );
        let decoded = decode_shareable_viewing_key(LEGACY_RAW_SHAREABLE_VIEWING_KEY)
            .unwrap_or_else(|_| panic!("legacy shareable viewing key should decode"));

        assert_eq!(decoded, expected_payload);
        assert_eq!(address_for_payload(&decoded), COMMUNITY_EXPECTED_ADDRESS);
    }

    #[test]
    fn decodes_mixed_key_field_encodings() {
        let expected_payload = ShareableViewingKeyData::new(
            ViewingPrivateKey::new(hex_array::<32>(COMMUNITY_VIEWING_PRIVATE_KEY)),
            PackedSpendingPublicKey::new(hex_array::<32>(COMMUNITY_PACKED_SPENDING_PUBLIC_KEY)),
        );
        let viewing_private_key = ByteBuf::from(hex_decode(COMMUNITY_VIEWING_PRIVATE_KEY));
        let packed_spending_public_key =
            ByteBuf::from(hex_decode(COMMUNITY_PACKED_SPENDING_PUBLIC_KEY));

        let string_viewing_key =
            encode_fields(COMMUNITY_VIEWING_PRIVATE_KEY, &packed_spending_public_key);
        let bytes_viewing_key =
            encode_fields(&viewing_private_key, COMMUNITY_PACKED_SPENDING_PUBLIC_KEY);

        assert_eq!(
            decode_shareable_viewing_key(&string_viewing_key)
                .unwrap_or_else(|_| panic!("mixed viewing key should decode")),
            expected_payload
        );
        assert_eq!(
            decode_shareable_viewing_key(&bytes_viewing_key)
                .unwrap_or_else(|_| panic!("mixed viewing key should decode")),
            expected_payload
        );
    }

    #[test]
    fn rejects_invalid_string_key_fields() {
        let cases = [
            (
                encode_fields(
                    &COMMUNITY_VIEWING_PRIVATE_KEY[..63],
                    COMMUNITY_PACKED_SPENDING_PUBLIC_KEY,
                ),
                ShareableViewingKeyError::InvalidViewingPrivateKeyLength(63),
            ),
            (
                encode_fields(
                    format!("{COMMUNITY_VIEWING_PRIVATE_KEY}a"),
                    COMMUNITY_PACKED_SPENDING_PUBLIC_KEY,
                ),
                ShareableViewingKeyError::InvalidViewingPrivateKeyLength(65),
            ),
            (
                encode_fields(
                    COMMUNITY_VIEWING_PRIVATE_KEY,
                    &COMMUNITY_PACKED_SPENDING_PUBLIC_KEY[..63],
                ),
                ShareableViewingKeyError::InvalidPackedSpendingPublicKeyLength(63),
            ),
            (
                encode_fields(
                    COMMUNITY_VIEWING_PRIVATE_KEY,
                    format!("{COMMUNITY_PACKED_SPENDING_PUBLIC_KEY}a"),
                ),
                ShareableViewingKeyError::InvalidPackedSpendingPublicKeyLength(65),
            ),
            (
                encode_fields(
                    format!("{}g", &COMMUNITY_VIEWING_PRIVATE_KEY[..63]),
                    COMMUNITY_PACKED_SPENDING_PUBLIC_KEY,
                ),
                ShareableViewingKeyError::InvalidHex,
            ),
            (
                encode_fields(
                    COMMUNITY_VIEWING_PRIVATE_KEY,
                    format!("{}g", &COMMUNITY_PACKED_SPENDING_PUBLIC_KEY[..63]),
                ),
                ShareableViewingKeyError::InvalidHex,
            ),
            (
                encode_fields(
                    format!("0x{COMMUNITY_VIEWING_PRIVATE_KEY}"),
                    COMMUNITY_PACKED_SPENDING_PUBLIC_KEY,
                ),
                ShareableViewingKeyError::InvalidViewingPrivateKeyLength(66),
            ),
            (
                encode_fields(
                    COMMUNITY_VIEWING_PRIVATE_KEY,
                    format!("0x{COMMUNITY_PACKED_SPENDING_PUBLIC_KEY}"),
                ),
                ShareableViewingKeyError::InvalidPackedSpendingPublicKeyLength(66),
            ),
        ];

        for (encoded, expected) in cases {
            let error =
                expect_err(decode_shareable_viewing_key(&encoded), "invalid field should fail");
            assert_eq!(error, expected);
        }
    }

    fn hex_array<const N: usize>(hex: &str) -> [u8; N] {
        let bytes = hex_decode(hex);
        bytes.try_into().unwrap_or_else(|_| panic!("test vector should match requested length"))
    }

    fn hex_decode(hex: &str) -> Vec<u8> {
        super::decode_hex(hex).unwrap_or_else(|_| panic!("test hex should be valid"))
    }

    fn hex_encode(bytes: &[u8]) -> String {
        super::encode_hex(bytes)
    }

    fn expect_err<T, E>(result: Result<T, E>, message: &str) -> E {
        match result {
            Ok(_) => panic!("{message}"),
            Err(error) => error,
        }
    }
}
