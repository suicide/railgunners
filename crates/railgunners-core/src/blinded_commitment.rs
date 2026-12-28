//! Blinded commitment derivation for transact outputs.
//!
//! The blinded commitment is `poseidon([commitment, notePublicKey,
//! globalTreePosition])` where the global position is
//! `tree * TREE_MAX_ITEMS + index`. Unshield outputs use the Railgun txid
//! instead and are not derived here.

use core::fmt;

use ark_bn254::Fr;
use num_bigint::BigUint;
use railgunners_types::{NoteCommitment, NotePublicKey, UtxoLeafCoordinate, UtxoTreeCoordinate};

use crate::{PositionError, crypto::poseidon, global_tree_position};

/// Error returned when blinded commitment derivation fails.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The supplied coordinates could not form a global tree position.
    Position(PositionError),
    /// Poseidon hashing failed unexpectedly.
    DerivationFailure,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Position(error) => error.fmt(formatter),
            Self::DerivationFailure => formatter.write_str("failed to derive blinded commitment"),
        }
    }
}

impl std::error::Error for Error {}

/// Derives the POI blinded commitment for a transact output.
///
/// The global tree position is `tree * TREE_MAX_ITEMS + index`, computed with
/// [`global_tree_position`]. The result is the Poseidon field element as a
/// big-endian integer.
///
/// # Errors
///
/// Returns [`Error::Position`] if the coordinates cannot form a global tree
/// position or [`Error::DerivationFailure`] if Poseidon hashing fails.
pub fn derive(
    commitment: &NoteCommitment,
    note_public_key: &NotePublicKey,
    tree: UtxoTreeCoordinate,
    index: UtxoLeafCoordinate,
) -> Result<BigUint, Error> {
    let global_tree_position = global_tree_position(tree, index).map_err(Error::Position)?;
    let inputs = [
        poseidon::field_from_biguint(commitment.value()).map_err(|_| Error::DerivationFailure)?,
        poseidon::field_from_biguint(note_public_key.value())
            .map_err(|_| Error::DerivationFailure)?,
        Fr::from(global_tree_position.get()),
    ];
    let hash = poseidon::hash_fields(&inputs).map_err(|_| Error::DerivationFailure)?;

    Ok(poseidon::field_to_biguint(hash))
}

#[cfg(test)]
mod tests {
    use num_bigint::BigUint;
    use railgunners_types::{
        NoteCommitment, NotePublicKey, UtxoLeafCoordinate, UtxoTreeCoordinate,
    };

    use super::derive;

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureFile {
        blinded_commitments: Vec<Case>,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Case {
        name: String,
        commitment: String,
        note_public_key: String,
        tree: u16,
        index: u16,
        global_tree_position: u64,
        blinded_commitment: String,
    }

    fn fixtures() -> FixtureFile {
        serde_json::from_str(include_str!("../testdata/transaction_call/railgun-txids.json"))
            .unwrap_or_else(|error| panic!("railgun txid fixtures should parse: {error}"))
    }

    fn hex32(value: &str) -> [u8; 32] {
        let trimmed = value.strip_prefix("0x").unwrap_or(value);
        assert_eq!(trimmed.len(), 64, "expected a 32-byte hex value");

        let mut bytes = [0_u8; 32];
        for (index, chunk) in trimmed.as_bytes().chunks_exact(2).enumerate() {
            let high = (chunk[0] as char)
                .to_digit(16)
                .unwrap_or_else(|| panic!("invalid hex nibble at index {}", index * 2));
            let low = (chunk[1] as char)
                .to_digit(16)
                .unwrap_or_else(|| panic!("invalid hex nibble at index {}", index * 2 + 1));
            bytes[index] = u8::try_from((high << 4) | low)
                .unwrap_or_else(|_| panic!("hex byte should fit into u8"));
        }
        bytes
    }

    fn field_value(value: &str) -> BigUint {
        BigUint::from_bytes_be(&hex32(value))
    }

    #[test]
    fn matches_engine_vectors_including_non_zero_tree() {
        let fixtures = fixtures();
        assert!(!fixtures.blinded_commitments.is_empty());

        for case in &fixtures.blinded_commitments {
            let commitment =
                NoteCommitment::new(field_value(&case.commitment)).unwrap_or_else(|error| {
                    panic!("{} commitment should validate: {error}", case.name)
                });
            let note_public_key = NotePublicKey::new(field_value(&case.note_public_key))
                .unwrap_or_else(|error| panic!("{} npk should validate: {error}", case.name));
            let tree = UtxoTreeCoordinate::in_tree(case.tree);
            let index = UtxoLeafCoordinate::in_tree(case.index);

            let derived = derive(&commitment, &note_public_key, tree, index)
                .unwrap_or_else(|error| panic!("{} should derive: {error}", case.name));

            assert_eq!(derived, field_value(&case.blinded_commitment), "{}", case.name);
            assert_eq!(
                crate::global_tree_position(tree, index)
                    .unwrap_or_else(|error| panic!(
                        "{} position should compute: {error}",
                        case.name
                    ))
                    .get(),
                case.global_tree_position,
                "{}",
                case.name
            );
        }
    }
}
