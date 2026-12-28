//! Local Groth16 verification of pre-transaction POI proofs.
//!
//! The embedded verification keys are prepared once per
//! [`PreTransactionPoiVerifier`] and reused for every proof. Verification
//! follows the upstream engine pre-transaction POI validation flow: bind the
//! proof to the transaction's txid leaf through the dummy txid Merkle proof,
//! then verify the Groth16 proof over the circuit's exact public-signal order.
//!
//! Verification establishes the dummy txid-root binding to the decoded V2
//! transaction and Groth16 validity over the supplied public signals. It does
//! not establish that the payload's `poiMerkleroots` are trusted, current, or
//! accepted by POI list policy; callers must validate those separately.
//!
//! # Strictness
//!
//! Proof coordinates and public inputs use canonical decimal strings or
//! `0x`-prefixed hex whose numeric value is below the relevant BN254 field
//! modulus: base field `p` for proof coordinates and scalar field `r` for
//! public inputs. Leading-zero and zero-padded spellings within the digit caps
//! below are accepted, but values are never reduced modulo a field. Point
//! shapes are fixed by [`Groth16Proof`], and every non-identity point must be
//! on curve and in the correct subgroup. Over-long root or commitment lists
//! are rejected rather than truncated.

use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ff::{BigInteger, One, PrimeField, Zero};
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, VerifyingKey, prepare_verifying_key};
use num_bigint::BigUint;
use railgunners_core::{
    create_dummy_merkle_proof, parse_canonical_field_bytes, railgun_merkle_zero,
    transaction_call::V2TransactionId,
};
use railgunners_types::{Groth16Proof, MerkleRoot, RailgunTxid, UtxoTreeCoordinate};
use serde::Deserialize;

use crate::{PreTransactionPoi, validation::leaf_hash_fields};

const POI_3X3_VKEY_JSON: &str = include_str!("../data/POI_3x3/vkey.json");
const POI_13X13_VKEY_JSON: &str = include_str!("../data/POI_13x13/vkey.json");

const POI_3X3_MAX_INPUTS: usize = 3;
const POI_3X3_MAX_OUTPUTS: usize = 3;
const POI_13X13_MAX_INPUTS: usize = 13;
const POI_13X13_MAX_OUTPUTS: usize = 13;

const SMALL_SHAPE_BOUND: usize = 3;

// BN254 base field p and scalar field r are both 254-bit values with 64 hex
// digits and 77 decimal digits; a 32-byte padded field encoding has at most
// 64 hex digits. Reject longer spellings before BigUint conversion so
// arbitrarily long client input never reaches bignum parsing. Leading-zero
// padded spellings within these caps remain accepted.
const MAX_FIELD_HEX_DIGITS: usize = 64;
const MAX_FIELD_DECIMAL_DIGITS: usize = 77;

/// Error returned when preparing or verifying a pre-transaction POI proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PreTransactionPoiVerificationError {
    /// The proof's `txidMerkleroot` does not match the dummy txid Merkle root
    /// derived from the transaction, so the proof belongs to another
    /// transaction.
    TxidMerklerootMismatch {
        /// Dummy txid Merkle root derived from the transaction.
        expected: MerkleRoot,
        /// Txid Merkle root carried by the proof payload.
        actual: MerkleRoot,
    },
    /// An embedded verification key could not be parsed or prepared.
    InvalidVerificationKey(&'static str),
    /// A proof coordinate, point, or point shape is malformed.
    MalformedProof(&'static str),
    /// The proof payload's public inputs are malformed for the selected circuit.
    MalformedPublicInputs(&'static str),
    /// The proof was well-formed but did not verify against the embedded key
    /// and bound public inputs.
    ProofVerificationFailed,
}

impl core::fmt::Display for PreTransactionPoiVerificationError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TxidMerklerootMismatch { .. } => {
                formatter.write_str("POI proof txid merkle root does not match the transaction")
            }
            Self::InvalidVerificationKey(message)
            | Self::MalformedProof(message)
            | Self::MalformedPublicInputs(message) => formatter.write_str(message),
            Self::ProofVerificationFailed => {
                formatter.write_str("POI Groth16 proof did not verify")
            }
        }
    }
}

impl std::error::Error for PreTransactionPoiVerificationError {}

/// Prepared verifier for pre-transaction POI Groth16 proofs.
///
/// Construction parses and prepares both embedded verification keys once. The
/// resulting value is reused for every [`Self::verify`] call.
///
/// This verifier only establishes the dummy txid-root binding to the decoded
/// transaction and Groth16 validity over the supplied public signals. It does
/// not establish that `poiMerkleroots` are trusted, current, or accepted by POI
/// list policy; callers must validate POI-root provenance and policy
/// separately.
pub struct PreTransactionPoiVerifier {
    pvk_3x3: PreparedVerifyingKey<Bn254>,
    pvk_13x13: PreparedVerifyingKey<Bn254>,
}

impl PreTransactionPoiVerifier {
    /// Parses and prepares both embedded POI verification keys (`3x3` and
    /// `13x13`).
    ///
    /// # Errors
    ///
    /// Returns [`PreTransactionPoiVerificationError::InvalidVerificationKey`]
    /// if an embedded key is malformed or does not match its circuit shape.
    pub fn new() -> Result<Self, PreTransactionPoiVerificationError> {
        let pvk_3x3 =
            prepare_embedded_key(POI_3X3_VKEY_JSON, POI_3X3_MAX_INPUTS, POI_3X3_MAX_OUTPUTS)?;
        let pvk_13x13 =
            prepare_embedded_key(POI_13X13_VKEY_JSON, POI_13X13_MAX_INPUTS, POI_13X13_MAX_OUTPUTS)?;

        Ok(Self { pvk_3x3, pvk_13x13 })
    }

    /// Verifies one pre-transaction POI proof for a decoded V2 transaction.
    ///
    /// The verification derives the transaction's pre-transaction POI txid leaf
    /// hash and dummy txid Merkle root, checks the proof's `txidMerkleroot`,
    /// selects the `3x3` circuit when the transaction has at most 3 nullifiers
    /// and at most 3 commitments (including an unshield output) or the `13x13`
    /// circuit otherwise, and verifies the Groth16 proof against the embedded
    /// verification key with public signals ordered as:
    ///
    /// `blindedCommitmentsOut` padded with zero to `maxOutputs`,
    /// `txidMerkleroot`, `railgunTxidIfHasUnshield`, and `poiMerkleroots`
    /// padded with the canonical RAILGUN Merkle zero to `maxInputs`.
    ///
    /// This checks transaction binding and Groth16 validity only. It does not
    /// prove that `poiMerkleroots` are trusted, current, or accepted by any POI
    /// list policy; callers must validate POI-root provenance and policy
    /// separately.
    ///
    /// # Errors
    ///
    /// Returns [`PreTransactionPoiVerificationError::TxidMerklerootMismatch`]
    /// when the proof belongs to another transaction,
    /// [`PreTransactionPoiVerificationError::MalformedProof`] or
    /// [`PreTransactionPoiVerificationError::MalformedPublicInputs`] when the
    /// proof or its inputs are malformed for the selected circuit, and
    /// [`PreTransactionPoiVerificationError::ProofVerificationFailed`] when
    /// the proof does not verify.
    pub fn verify(
        &self,
        transaction: &V2TransactionId,
        proof: &PreTransactionPoi,
    ) -> Result<(), PreTransactionPoiVerificationError> {
        self.verify_fields(
            transaction.railgun_txid(),
            transaction.utxo_tree_in(),
            transaction.nullifier_count(),
            transaction.commitment_count(),
            proof,
        )
    }

    fn verify_fields(
        &self,
        railgun_txid: &RailgunTxid,
        utxo_tree_in: UtxoTreeCoordinate,
        nullifier_count: usize,
        commitment_count: usize,
        proof: &PreTransactionPoi,
    ) -> Result<(), PreTransactionPoiVerificationError> {
        // A non-canonical root cannot match a derived canonical root, so reject
        // it as malformed input before comparing roots.
        canonical_bytes_to_fr(proof.txid_merkleroot().as_bytes())
            .map_err(PreTransactionPoiVerificationError::MalformedPublicInputs)?;

        let leaf = leaf_hash_fields(railgun_txid, utxo_tree_in).map_err(|_| {
            PreTransactionPoiVerificationError::MalformedPublicInputs(
                "failed to derive pre-transaction POI txid leaf hash",
            )
        })?;
        let dummy_proof = create_dummy_merkle_proof(&leaf).map_err(|_| {
            PreTransactionPoiVerificationError::MalformedPublicInputs(
                "failed to derive dummy txid merkle proof",
            )
        })?;
        if dummy_proof.root() != proof.txid_merkleroot() {
            return Err(PreTransactionPoiVerificationError::TxidMerklerootMismatch {
                expected: *dummy_proof.root(),
                actual: *proof.txid_merkleroot(),
            });
        }

        let (max_inputs, max_outputs) = circuit_shape(nullifier_count, commitment_count);
        let public_inputs = build_public_inputs(max_inputs, max_outputs, proof)?;
        let proof_points = parse_proof(proof.snark_proof())?;
        let pvk = self.prepared_key(max_inputs, max_outputs);
        if pvk.vk.gamma_abc_g1.len() != public_inputs.len() + 1 {
            return Err(PreTransactionPoiVerificationError::InvalidVerificationKey(
                "POI verification key IC length does not match the circuit public inputs",
            ));
        }

        match Groth16::<Bn254>::verify_proof(pvk, &proof_points, &public_inputs) {
            Ok(true) => Ok(()),
            Ok(false) | Err(_) => Err(PreTransactionPoiVerificationError::ProofVerificationFailed),
        }
    }

    fn prepared_key(&self, max_inputs: usize, max_outputs: usize) -> &PreparedVerifyingKey<Bn254> {
        if max_inputs == POI_3X3_MAX_INPUTS && max_outputs == POI_3X3_MAX_OUTPUTS {
            &self.pvk_3x3
        } else {
            &self.pvk_13x13
        }
    }
}

fn circuit_shape(nullifier_count: usize, commitment_count: usize) -> (usize, usize) {
    if nullifier_count <= SMALL_SHAPE_BOUND && commitment_count <= SMALL_SHAPE_BOUND {
        (POI_3X3_MAX_INPUTS, POI_3X3_MAX_OUTPUTS)
    } else {
        (POI_13X13_MAX_INPUTS, POI_13X13_MAX_OUTPUTS)
    }
}

#[derive(Deserialize)]
struct VerifyingKeyJson {
    protocol: String,
    curve: String,
    #[serde(rename = "nPublic")]
    n_public: usize,
    #[serde(rename = "vk_alpha_1")]
    alpha_g1: [String; 3],
    #[serde(rename = "vk_beta_2")]
    beta_g2: [[String; 2]; 3],
    #[serde(rename = "vk_gamma_2")]
    gamma_g2: [[String; 2]; 3],
    #[serde(rename = "vk_delta_2")]
    delta_g2: [[String; 2]; 3],
    #[serde(rename = "IC")]
    ic: Vec<[String; 3]>,
}

fn prepare_embedded_key(
    json: &str,
    max_inputs: usize,
    max_outputs: usize,
) -> Result<PreparedVerifyingKey<Bn254>, PreTransactionPoiVerificationError> {
    let key: VerifyingKeyJson = serde_json::from_str(json).map_err(|_| {
        PreTransactionPoiVerificationError::InvalidVerificationKey(
            "embedded POI verification key JSON is malformed",
        )
    })?;

    if key.protocol != "groth16" || key.curve != "bn128" {
        return Err(PreTransactionPoiVerificationError::InvalidVerificationKey(
            "embedded POI verification key must be a bn128 groth16 key",
        ));
    }
    let expected_public_inputs = max_inputs + max_outputs + 2;
    if key.n_public != expected_public_inputs || key.ic.len() != expected_public_inputs + 1 {
        return Err(PreTransactionPoiVerificationError::InvalidVerificationKey(
            "embedded POI verification key IC length does not match its circuit shape",
        ));
    }

    let alpha_g1 = vkey_g1(&key.alpha_g1)
        .map_err(PreTransactionPoiVerificationError::InvalidVerificationKey)?;
    let beta_g2 = vkey_g2(&key.beta_g2)
        .map_err(PreTransactionPoiVerificationError::InvalidVerificationKey)?;
    let gamma_g2 = vkey_g2(&key.gamma_g2)
        .map_err(PreTransactionPoiVerificationError::InvalidVerificationKey)?;
    let delta_g2 = vkey_g2(&key.delta_g2)
        .map_err(PreTransactionPoiVerificationError::InvalidVerificationKey)?;
    let mut gamma_abc_g1 = Vec::with_capacity(key.ic.len());
    for input in &key.ic {
        gamma_abc_g1.push(
            vkey_g1(input).map_err(PreTransactionPoiVerificationError::InvalidVerificationKey)?,
        );
    }

    let vk = VerifyingKey { alpha_g1, beta_g2, gamma_g2, delta_g2, gamma_abc_g1 };
    Ok(prepare_verifying_key(&vk))
}

fn vkey_g1(coordinates: &[String; 3]) -> Result<G1Affine, &'static str> {
    let third = parse_canonical_field::<Fq>(&coordinates[2])?;
    if !third.is_one() {
        return Err("verification key G1 point must have standard third coordinate 1");
    }
    parse_g1_xy(&coordinates[0], &coordinates[1])
}

fn vkey_g2(coordinates: &[[String; 2]; 3]) -> Result<G2Affine, &'static str> {
    let x = parse_fq2(&coordinates[0])?;
    let y = parse_fq2(&coordinates[1])?;
    let third = parse_fq2(&coordinates[2])?;
    if third != Fq2::new(Fq::one(), Fq::zero()) {
        return Err("verification key G2 point must have standard third coordinate [1, 0]");
    }
    validate_g2_point(x, y)
}

fn parse_proof(proof: &Groth16Proof) -> Result<Proof<Bn254>, PreTransactionPoiVerificationError> {
    let a = parse_g1_xy(&proof.pi_a()[0], &proof.pi_a()[1])
        .map_err(PreTransactionPoiVerificationError::MalformedProof)?;
    // Client bundles serialize snarkjs G2 coordinates as [[x0, x1], [y0, y1]],
    // matching arkworks Fq2 coefficient order directly.
    let b =
        parse_proof_g2(proof.pi_b()).map_err(PreTransactionPoiVerificationError::MalformedProof)?;
    let c = parse_g1_xy(&proof.pi_c()[0], &proof.pi_c()[1])
        .map_err(PreTransactionPoiVerificationError::MalformedProof)?;

    Ok(Proof { a, b, c })
}

fn parse_proof_g2(pi_b: &[[String; 2]; 2]) -> Result<G2Affine, &'static str> {
    let x = parse_fq2(&pi_b[0])?;
    let y = parse_fq2(&pi_b[1])?;
    validate_g2_point(x, y)
}

fn parse_fq2(pair: &[String; 2]) -> Result<Fq2, &'static str> {
    let c0 = parse_canonical_field::<Fq>(&pair[0])?;
    let c1 = parse_canonical_field::<Fq>(&pair[1])?;
    Ok(Fq2::new(c0, c1))
}

fn parse_g1_xy(x_value: &str, y_value: &str) -> Result<G1Affine, &'static str> {
    let x = parse_canonical_field::<Fq>(x_value)?;
    let y = parse_canonical_field::<Fq>(y_value)?;
    if x.is_zero() && y.is_zero() {
        return Err("G1 point at infinity is not allowed");
    }
    let point = G1Affine::new_unchecked(x, y);
    if !point.is_on_curve() {
        return Err("G1 point is not on curve");
    }
    if !point.is_in_correct_subgroup_assuming_on_curve() {
        return Err("G1 point is not in the correct subgroup");
    }
    Ok(point)
}

fn validate_g2_point(x: Fq2, y: Fq2) -> Result<G2Affine, &'static str> {
    if x.is_zero() && y.is_zero() {
        return Err("G2 point at infinity is not allowed");
    }
    let point = G2Affine::new_unchecked(x, y);
    if !point.is_on_curve() {
        return Err("G2 point is not on curve");
    }
    if !point.is_in_correct_subgroup_assuming_on_curve() {
        return Err("G2 point is not in the correct subgroup");
    }
    Ok(point)
}

fn parse_field_integer(value: &str) -> Result<BigUint, &'static str> {
    if let Some(hex) = value.strip_prefix("0x") {
        if hex.is_empty() {
            return Err("field element hex encoding is malformed");
        }
        if hex.len() > MAX_FIELD_HEX_DIGITS {
            return Err("field element hex encoding exceeds maximum length");
        }
        if !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("field element hex encoding is malformed");
        }
        return BigUint::parse_bytes(hex.as_bytes(), 16)
            .ok_or("field element hex encoding is malformed");
    }

    if value.is_empty() {
        return Err("field element decimal encoding is malformed");
    }
    if value.len() > MAX_FIELD_DECIMAL_DIGITS {
        return Err("field element decimal encoding exceeds maximum length");
    }
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("field element decimal encoding is malformed");
    }
    BigUint::parse_bytes(value.as_bytes(), 10).ok_or("field element decimal encoding is malformed")
}

fn parse_canonical_field<F: PrimeField>(value: &str) -> Result<F, &'static str> {
    let integer = parse_field_integer(value)?;
    let bytes = integer.to_bytes_be();
    if bytes.len() > 32 {
        return Err("field element is not canonical");
    }

    let field = F::from_be_bytes_mod_order(&bytes);
    let roundtrip = BigUint::from_bytes_be(&field.into_bigint().to_bytes_be());
    if roundtrip == integer { Ok(field) } else { Err("field element is not canonical") }
}

fn canonical_bytes_to_fr(bytes: &[u8; 32]) -> Result<Fr, &'static str> {
    parse_canonical_field_bytes(bytes)
        .map_err(|_| "field element must be canonical BN254 scalar bytes")?;
    Ok(Fr::from_be_bytes_mod_order(bytes))
}

fn canonical_biguint_to_fr(value: &BigUint) -> Result<Fr, &'static str> {
    let bytes = value.to_bytes_be();
    if bytes.len() > 32 {
        return Err("field element must be canonical BN254 scalar bytes");
    }
    let mut padded = [0_u8; 32];
    let start = 32 - bytes.len();
    padded[start..].copy_from_slice(&bytes);
    canonical_bytes_to_fr(&padded)
}

fn merkle_zero_fr() -> Result<Fr, PreTransactionPoiVerificationError> {
    canonical_biguint_to_fr(&railgun_merkle_zero()).map_err(|_| {
        PreTransactionPoiVerificationError::InvalidVerificationKey(
            "canonical RAILGUN Merkle zero is not a canonical BN254 scalar",
        )
    })
}

fn build_public_inputs(
    max_inputs: usize,
    max_outputs: usize,
    proof: &PreTransactionPoi,
) -> Result<Vec<Fr>, PreTransactionPoiVerificationError> {
    let blinded_commitments_out = proof.blinded_commitments_out();
    if blinded_commitments_out.len() > max_outputs {
        return Err(PreTransactionPoiVerificationError::MalformedPublicInputs(
            "blindedCommitmentsOut exceeds the POI circuit output capacity",
        ));
    }
    let poi_merkleroots = proof.poi_merkleroots();
    if poi_merkleroots.is_empty() {
        return Err(PreTransactionPoiVerificationError::MalformedPublicInputs(
            "poiMerkleroots must include at least one POI merkleroot",
        ));
    }
    if poi_merkleroots.len() > max_inputs {
        return Err(PreTransactionPoiVerificationError::MalformedPublicInputs(
            "poiMerkleroots exceeds the POI circuit input capacity",
        ));
    }

    let mut public_inputs = Vec::with_capacity(max_outputs + 2 + max_inputs);
    for commitment in blinded_commitments_out {
        public_inputs.push(
            canonical_biguint_to_fr(commitment.value())
                .map_err(PreTransactionPoiVerificationError::MalformedPublicInputs)?,
        );
    }
    while public_inputs.len() < max_outputs {
        public_inputs.push(Fr::zero());
    }

    public_inputs.push(
        canonical_bytes_to_fr(proof.txid_merkleroot().as_bytes())
            .map_err(PreTransactionPoiVerificationError::MalformedPublicInputs)?,
    );
    public_inputs.push(
        canonical_biguint_to_fr(proof.railgun_txid_if_has_unshield().value())
            .map_err(PreTransactionPoiVerificationError::MalformedPublicInputs)?,
    );
    for root in poi_merkleroots {
        public_inputs.push(
            canonical_bytes_to_fr(root.as_bytes())
                .map_err(PreTransactionPoiVerificationError::MalformedPublicInputs)?,
        );
    }

    let merkle_zero = merkle_zero_fr()?;
    while public_inputs.len() < max_outputs + 2 + max_inputs {
        public_inputs.push(merkle_zero);
    }

    Ok(public_inputs)
}

#[cfg(test)]
mod tests;
