use std::collections::{BTreeMap, HashMap};

use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, One, PrimeField};
use ark_groth16::Groth16;
use num_bigint::BigUint;
use railgunners_core::transaction_call::decode;
use railgunners_types::{
    BN254_SCALAR_FIELD_MODULUS_BYTES, UtxoTreeCoordinate, bn254_scalar_field_modulus,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::{
    POI_3X3_VKEY_JSON, POI_13X13_VKEY_JSON, PreTransactionPoiVerificationError,
    PreTransactionPoiVerifier, build_public_inputs, canonical_biguint_to_fr, circuit_shape,
    parse_canonical_field, parse_proof, vkey_g1, vkey_g2,
};
use crate::{
    BlindedCommitment, PreTransactionPoi, TxidLeafHash,
    validation::{derive_pre_transaction_poi_leaf_hash, leaf_hash_fields},
};

const POI_3X3_VKEY_SHA256: &str =
    "1b0cb0ddc44c39f24c4ce1285e21f526f64161bc8ef1fbbbd3325ddf5e597704";
const POI_13X13_VKEY_SHA256: &str =
    "83ee1483195cd060ea589ee7588fec88b14862fc72989e7bb12335c012f810a0";

#[derive(Clone, Deserialize)]
struct PpoiFixture {
    input_count: usize,
    output_count: usize,
    pre_tx_poi: PreTxPoiFixture,
    public_context: PublicContextFixture,
    public_signals: Vec<String>,
}

#[derive(Clone, Deserialize)]
struct PreTxPoiFixture {
    #[serde(rename = "blindedCommitmentsOut")]
    blinded_commitments_out: Vec<String>,
    #[serde(rename = "poiMerkleroots")]
    poi_merkleroots: Vec<String>,
    #[serde(rename = "railgunTxidIfHasUnshield")]
    railgun_txid_if_has_unshield: String,
    #[serde(rename = "snarkProof")]
    snark_proof: ProofFixture,
    #[serde(rename = "txidMerkleroot")]
    txid_merkleroot: String,
}

#[derive(Clone, Deserialize)]
#[allow(clippy::struct_field_names)]
struct ProofFixture {
    pi_a: [String; 2],
    pi_b: [[String; 2]; 2],
    pi_c: [String; 2],
}

#[derive(Clone, Deserialize)]
struct PublicContextFixture {
    input_tree: u16,
    nullifiers: Vec<String>,
    commitments_out: Vec<String>,
    railgun_txid: String,
    txid_leaf_hash: String,
}

#[derive(Deserialize)]
struct EngineFixture {
    cases: Vec<EngineCase>,
}

#[derive(Deserialize)]
struct EngineCase {
    name: String,
    calldata: String,
    list_key: String,
    bundle: BTreeMap<String, BTreeMap<String, EngineProofFixture>>,
    expected_txids: Vec<ExpectedTransaction>,
}

#[derive(Clone, Deserialize)]
struct EngineProofFixture {
    #[serde(rename = "snarkProof")]
    snark_proof: ProofFixture,
    #[serde(rename = "txidMerkleroot")]
    txid_merkleroot: String,
    #[serde(rename = "poiMerkleroots")]
    poi_merkleroots: Vec<String>,
    #[serde(rename = "blindedCommitmentsOut")]
    blinded_commitments_out: Vec<String>,
    #[serde(rename = "railgunTxidIfHasUnshield")]
    railgun_txid_if_has_unshield: String,
}

#[derive(Deserialize)]
struct ExpectedTransaction {
    railgun_txid: String,
    utxo_tree_in: u16,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn ppoi_fixture(name: &str) -> PpoiFixture {
    let raw = match name {
        "ppoi_3x3.json" => include_str!("../../testdata/ppoi/ppoi_3x3.json"),
        "ppoi_3x3_two_outputs.json" => {
            include_str!("../../testdata/ppoi/ppoi_3x3_two_outputs.json")
        }
        "ppoi_13x13_unshield.json" => {
            include_str!("../../testdata/ppoi/ppoi_13x13_unshield.json")
        }
        "ppoi_3x3_previous.json" => include_str!("../../testdata/ppoi/ppoi_3x3_previous.json"),
        other => panic!("unknown PPOI fixture: {other}"),
    };
    serde_json::from_str(raw)
        .unwrap_or_else(|error| panic!("PPOI fixture {name} should parse: {error}"))
}

fn engine_fixture() -> EngineFixture {
    serde_json::from_str(include_str!("../../testdata/engine/poi_validation.json"))
        .unwrap_or_else(|error| panic!("engine POI fixture should parse: {error}"))
}

fn strip_hex_prefix(value: &str) -> &str {
    value.strip_prefix("0x").unwrap_or(value)
}

fn decode_hex_bytes(value: &str) -> Vec<u8> {
    hex::decode(strip_hex_prefix(value))
        .unwrap_or_else(|error| panic!("fixture hex should decode: {error}"))
}

fn decode_hex32(value: &str) -> [u8; 32] {
    decode_hex_bytes(value).try_into().unwrap_or_else(|_| panic!("fixture hex should be 32 bytes"))
}

fn parse_root(value: &str) -> railgunners_types::MerkleRoot {
    railgunners_types::MerkleRoot::new(decode_hex32(value))
}

fn parse_biguint(value: &str) -> BigUint {
    let trimmed = strip_hex_prefix(value);
    BigUint::parse_bytes(trimmed.as_bytes(), 16)
        .unwrap_or_else(|| panic!("fixture hex value should parse: {value}"))
}

fn parse_railgun_txid(value: &str) -> railgunners_types::RailgunTxid {
    railgunners_types::RailgunTxid::new(parse_biguint(value))
        .unwrap_or_else(|error| panic!("fixture txid should validate: {error}"))
}

fn encode_biguint_hex(value: &BigUint) -> String {
    let bytes = value.to_bytes_be();
    let mut padded = [0_u8; 32];
    let start = 32 - bytes.len();
    padded[start..].copy_from_slice(&bytes);
    format!("0x{}", hex::encode(padded))
}

fn proof_from_fixture(proof: &ProofFixture) -> railgunners_types::Groth16Proof {
    railgunners_types::Groth16Proof::new(proof.pi_a.clone(), proof.pi_b.clone(), proof.pi_c.clone())
}

fn pre_tx_poi_from_fixture(fixture: &PreTxPoiFixture) -> PreTransactionPoi {
    PreTransactionPoi::new(
        proof_from_fixture(&fixture.snark_proof),
        parse_root(&fixture.txid_merkleroot),
        fixture.poi_merkleroots.iter().map(|root| parse_root(root)).collect(),
        fixture
            .blinded_commitments_out
            .iter()
            .map(|value| {
                BlindedCommitment::new(parse_biguint(value)).unwrap_or_else(|error| {
                    panic!("fixture blinded commitment should validate: {error}")
                })
            })
            .collect(),
        parse_railgun_txid(&fixture.railgun_txid_if_has_unshield),
    )
    .unwrap_or_else(|error| panic!("fixture pre-transaction POI should construct: {error}"))
}

fn engine_proof_to_pre_tx_poi(proof: &EngineProofFixture) -> PreTransactionPoi {
    PreTransactionPoi::new(
        proof_from_fixture(&proof.snark_proof),
        parse_root(&proof.txid_merkleroot),
        proof.poi_merkleroots.iter().map(|root| parse_root(root)).collect(),
        proof
            .blinded_commitments_out
            .iter()
            .map(|value| {
                BlindedCommitment::new(parse_biguint(value)).unwrap_or_else(|error| {
                    panic!("engine blinded commitment should validate: {error}")
                })
            })
            .collect(),
        parse_railgun_txid(&proof.railgun_txid_if_has_unshield),
    )
    .unwrap_or_else(|error| panic!("engine pre-transaction POI should construct: {error}"))
}

fn fixture_public_signals(fixture: &PpoiFixture) -> Vec<Fr> {
    fixture
        .public_signals
        .iter()
        .map(|value| {
            canonical_biguint_to_fr(&parse_biguint(value))
                .unwrap_or_else(|error| panic!("fixture public signal should convert: {error}"))
        })
        .collect()
}

fn base_field_modulus() -> BigUint {
    BigUint::from_bytes_be(&Fq::MODULUS.to_bytes_be())
}

fn base_field_modulus_hex() -> String {
    format!("0x{}", hex::encode(Fq::MODULUS.to_bytes_be()))
}

fn fq_decimal(value: Fq) -> String {
    BigUint::from_bytes_be(&value.into_bigint().to_bytes_be()).to_string()
}

fn zero_pad_hex_coordinate(value: &str) -> String {
    let digits = value.strip_prefix("0x").unwrap_or(value);
    assert!(digits.len() <= 64, "coordinate exceeds 64 hex digits");
    format!("0x{digits:0>64}")
}

fn fq2_strings(value: Fq2) -> [String; 2] {
    [fq_decimal(value.c0), fq_decimal(value.c1)]
}

fn g2_proof_strings(point: &G2Affine) -> [[String; 2]; 2] {
    [fq2_strings(point.x), fq2_strings(point.y)]
}

fn off_subgroup_g2_point() -> G2Affine {
    for first in 1_u64..1000 {
        for second in 0_u64..16 {
            let x = Fq2::new(Fq::from(first), Fq::from(second));
            if let Some(point) = G2Affine::get_point_from_x_unchecked(x, true)
                && point.is_on_curve()
                && !point.is_in_correct_subgroup_assuming_on_curve()
            {
                return point;
            }
        }
    }
    panic!("expected to find a G2 point on curve outside the prime-order subgroup");
}

type TestResult = Result<(), String>;

fn assert_verify_error(
    verifier: &PreTransactionPoiVerifier,
    transaction: &railgunners_core::transaction_call::V2TransactionId,
    proof: &PreTransactionPoi,
    check: impl FnOnce(&PreTransactionPoiVerificationError) -> bool,
) -> TestResult {
    match verifier.verify(transaction, proof) {
        Err(error) if check(&error) => Ok(()),
        Err(error) => Err(format!("unexpected verification error: {error:?}")),
        Ok(()) => Err("expected verification to fail".to_owned()),
    }
}

#[test]
fn embedded_vkey_hashes_match_pinned_values() {
    assert_eq!(sha256_hex(POI_3X3_VKEY_JSON.as_bytes()), POI_3X3_VKEY_SHA256);
    assert_eq!(sha256_hex(POI_13X13_VKEY_JSON.as_bytes()), POI_13X13_VKEY_SHA256);
}

#[test]
fn verifier_prepares_embedded_keys() {
    PreTransactionPoiVerifier::new()
        .unwrap_or_else(|error| panic!("embedded POI keys should prepare: {error}"));
}

#[test]
fn valid_fixtures_verify_with_exact_public_signal_order() {
    let verifier = PreTransactionPoiVerifier::new()
        .unwrap_or_else(|error| panic!("embedded POI keys should prepare: {error}"));

    for name in ["ppoi_3x3.json", "ppoi_3x3_two_outputs.json", "ppoi_13x13_unshield.json"] {
        let fixture = ppoi_fixture(name);
        let proof = pre_tx_poi_from_fixture(&fixture.pre_tx_poi);
        let context = &fixture.public_context;
        let txid = parse_railgun_txid(&context.railgun_txid);
        let tree = UtxoTreeCoordinate::in_tree(context.input_tree);

        let derived_leaf = leaf_hash_fields(&txid, tree)
            .unwrap_or_else(|error| panic!("{name}: txid leaf hash should derive: {error}"));
        assert_eq!(
            derived_leaf.as_bytes(),
            &decode_hex32(&context.txid_leaf_hash),
            "{name}: txid leaf hash should match fixture"
        );

        let nullifier_count = context.nullifiers.len();
        let commitment_count = context.commitments_out.len();
        assert_eq!(nullifier_count, fixture.input_count, "{name}: input count");
        assert_eq!(commitment_count, fixture.output_count, "{name}: output count");
        let expected_shape =
            if fixture.input_count <= 3 && fixture.output_count <= 3 { (3, 3) } else { (13, 13) };
        assert_eq!(circuit_shape(nullifier_count, commitment_count), expected_shape, "{name}");

        verifier
            .verify_fields(&txid, tree, nullifier_count, commitment_count, &proof)
            .unwrap_or_else(|error| panic!("{name}: valid proof should verify: {error}"));

        let public_inputs = build_public_inputs(expected_shape.0, expected_shape.1, &proof)
            .unwrap_or_else(|error| panic!("{name}: public inputs should build: {error}"));
        assert_eq!(public_inputs, fixture_public_signals(&fixture), "{name}: public signals");
    }
}

#[test]
fn previous_bundle_proof_fails_verification() {
    let verifier = PreTransactionPoiVerifier::new()
        .unwrap_or_else(|error| panic!("embedded POI keys should prepare: {error}"));
    let fixture = ppoi_fixture("ppoi_3x3_previous.json");
    let proof = pre_tx_poi_from_fixture(&fixture.pre_tx_poi);
    let context = &fixture.public_context;
    let txid = parse_railgun_txid(&context.railgun_txid);
    let tree = UtxoTreeCoordinate::in_tree(context.input_tree);

    let error = verifier
        .verify_fields(&txid, tree, context.nullifiers.len(), context.commitments_out.len(), &proof)
        .err()
        .unwrap_or_else(|| panic!("previous bundle proof should fail"));
    assert_eq!(error, PreTransactionPoiVerificationError::ProofVerificationFailed);
}

#[test]
fn engine_bundle_proofs_bind_to_calldata_and_fail_groth16() {
    let verifier = PreTransactionPoiVerifier::new()
        .unwrap_or_else(|error| panic!("embedded POI keys should prepare: {error}"));
    let fixture = engine_fixture();
    assert_eq!(fixture.cases.len(), 2);

    for case in &fixture.cases {
        let call = decode(&decode_hex_bytes(&case.calldata))
            .unwrap_or_else(|error| panic!("{}: calldata should decode: {error}", case.name));
        let ids = call
            .v2_transaction_ids()
            .unwrap_or_else(|error| panic!("{}: txids should derive: {error}", case.name))
            .unwrap_or_else(|| panic!("{}: calldata should expose v2 transaction ids", case.name));
        assert_eq!(ids.len(), case.expected_txids.len(), "{}", case.name);

        for (id, expected) in ids.iter().zip(&case.expected_txids) {
            assert_eq!(id.railgun_txid(), &parse_railgun_txid(&expected.railgun_txid));
            assert_eq!(id.utxo_tree_in(), UtxoTreeCoordinate::in_tree(expected.utxo_tree_in));
        }

        let list = case.bundle.get(&case.list_key).unwrap_or_else(|| {
            panic!("{}: bundle should contain list {}", case.name, case.list_key)
        });
        assert_eq!(list.len(), ids.len(), "{}: bundle entry count", case.name);

        let mut proofs = HashMap::new();
        for (leaf_hex, wire) in list {
            let leaf = TxidLeafHash::parse(leaf_hex)
                .unwrap_or_else(|error| panic!("{}: leaf key should parse: {error}", case.name));
            proofs.insert(leaf, engine_proof_to_pre_tx_poi(wire));
        }

        for id in ids {
            let leaf = derive_pre_transaction_poi_leaf_hash(id)
                .unwrap_or_else(|error| panic!("{}: leaf should derive: {error}", case.name));
            let proof = proofs.get(&leaf).unwrap_or_else(|| {
                panic!("{}: derived leaf should be present in bundle", case.name)
            });
            assert_verify_error(&verifier, id, proof, |error| {
                matches!(error, PreTransactionPoiVerificationError::ProofVerificationFailed)
            })
            .unwrap_or_else(|error| panic!("{}: {}", case.name, error));
        }

        if case.name == "three" {
            let unshield_id = ids
                .iter()
                .find(|id| {
                    id.railgun_txid()
                        == &parse_railgun_txid(
                            "0x172e84f653931ef519aba9532812efb41e6f20979c54bd1b6031b1d2bd8c1d3a",
                        )
                })
                .unwrap_or_else(|| panic!("three-transaction case should include unshield tx"));
            let unshield_leaf = derive_pre_transaction_poi_leaf_hash(unshield_id)
                .unwrap_or_else(|error| panic!("unshield leaf should derive: {error}"));
            let unshield_proof = proofs
                .get(&unshield_leaf)
                .unwrap_or_else(|| panic!("unshield proof should be present"));
            assert!(unshield_proof.blinded_commitments_out().is_empty());
            assert_eq!(unshield_proof.railgun_txid_if_has_unshield(), unshield_id.railgun_txid());

            let first_proof = proofs
                .get(
                    &derive_pre_transaction_poi_leaf_hash(&ids[0])
                        .unwrap_or_else(|error| panic!("first leaf should derive: {error}")),
                )
                .unwrap_or_else(|| panic!("first proof should be present"));
            assert_verify_error(&verifier, &ids[0], unshield_proof, |error| {
                matches!(error, PreTransactionPoiVerificationError::TxidMerklerootMismatch { .. })
            })
            .unwrap_or_else(|error| panic!("swapped entry should be rejected: {error}"));
            assert_verify_error(&verifier, unshield_id, first_proof, |error| {
                matches!(error, PreTransactionPoiVerificationError::TxidMerklerootMismatch { .. })
            })
            .unwrap_or_else(|error| panic!("reverse swapped entry should be rejected: {error}"));
        }
    }
}

#[test]
fn changed_public_signal_fails_groth16_verification() {
    let verifier = PreTransactionPoiVerifier::new()
        .unwrap_or_else(|error| panic!("embedded POI keys should prepare: {error}"));

    for name in ["ppoi_3x3.json", "ppoi_13x13_unshield.json"] {
        let fixture = ppoi_fixture(name);
        let proof = pre_tx_poi_from_fixture(&fixture.pre_tx_poi);
        let context = &fixture.public_context;
        let nullifier_count = context.nullifiers.len();
        let commitment_count = context.commitments_out.len();
        let (max_inputs, max_outputs) = circuit_shape(nullifier_count, commitment_count);
        let public_inputs = build_public_inputs(max_inputs, max_outputs, &proof)
            .unwrap_or_else(|error| panic!("{name}: public inputs should build: {error}"));
        let points = parse_proof(proof.snark_proof())
            .unwrap_or_else(|error| panic!("{name}: fixture proof should parse: {error}"));
        let pvk = verifier.prepared_key(max_inputs, max_outputs);

        for index in 0..public_inputs.len() {
            let mut changed = public_inputs.clone();
            changed[index] += Fr::one();
            let result = Groth16::<Bn254>::verify_proof(pvk, &points, &changed);
            assert!(
                !matches!(result, Ok(true)),
                "{name}: changed public signal {index} should fail verification"
            );
        }
    }
}

#[test]
fn changed_payload_fields_cannot_reuse_valid_proof() {
    let verifier = PreTransactionPoiVerifier::new()
        .unwrap_or_else(|error| panic!("embedded POI keys should prepare: {error}"));
    let fixture = ppoi_fixture("ppoi_3x3.json");
    let context = &fixture.public_context;
    let txid = parse_railgun_txid(&context.railgun_txid);
    let tree = UtxoTreeCoordinate::in_tree(context.input_tree);
    let nullifier_count = context.nullifiers.len();
    let commitment_count = context.commitments_out.len();

    let valid = pre_tx_poi_from_fixture(&fixture.pre_tx_poi);
    verifier
        .verify_fields(&txid, tree, nullifier_count, commitment_count, &valid)
        .unwrap_or_else(|error| panic!("baseline fixture should verify: {error}"));

    let mut blinded = fixture.pre_tx_poi.clone();
    let changed_blinded = parse_biguint(&blinded.blinded_commitments_out[0]) + BigUint::from(1_u8);
    blinded.blinded_commitments_out[0] = encode_biguint_hex(&changed_blinded);
    let blinded_proof = pre_tx_poi_from_fixture(&blinded);
    let error = verifier
        .verify_fields(&txid, tree, nullifier_count, commitment_count, &blinded_proof)
        .err()
        .unwrap_or_else(|| panic!("changed blinded commitment should fail"));
    assert_eq!(error, PreTransactionPoiVerificationError::ProofVerificationFailed);

    let mut unshield = fixture.pre_tx_poi.clone();
    unshield.railgun_txid_if_has_unshield = "0x01".to_owned();
    let unshield_proof = pre_tx_poi_from_fixture(&unshield);
    let error = verifier
        .verify_fields(&txid, tree, nullifier_count, commitment_count, &unshield_proof)
        .err()
        .unwrap_or_else(|| panic!("changed unshield txid should fail"));
    assert_eq!(error, PreTransactionPoiVerificationError::ProofVerificationFailed);

    let mut poi_roots = fixture.pre_tx_poi.clone();
    let mut root_bytes = decode_hex32(&poi_roots.poi_merkleroots[0]);
    root_bytes[0] = 0;
    root_bytes[31] ^= 1;
    poi_roots.poi_merkleroots[0] = format!("0x{}", hex::encode(root_bytes));
    let poi_roots_proof = pre_tx_poi_from_fixture(&poi_roots);
    let error = verifier
        .verify_fields(&txid, tree, nullifier_count, commitment_count, &poi_roots_proof)
        .err()
        .unwrap_or_else(|| panic!("changed POI merkleroot should fail"));
    assert_eq!(error, PreTransactionPoiVerificationError::ProofVerificationFailed);

    let mut txid_root = fixture.pre_tx_poi.clone();
    let mut txid_root_bytes = decode_hex32(&txid_root.txid_merkleroot);
    txid_root_bytes[0] = 0;
    txid_root_bytes[31] ^= 1;
    txid_root.txid_merkleroot = format!("0x{}", hex::encode(txid_root_bytes));
    let txid_root_proof = pre_tx_poi_from_fixture(&txid_root);
    let error = verifier
        .verify_fields(&txid, tree, nullifier_count, commitment_count, &txid_root_proof)
        .err()
        .unwrap_or_else(|| panic!("changed txid merkleroot should fail"));
    assert!(matches!(error, PreTransactionPoiVerificationError::TxidMerklerootMismatch { .. }));
}

#[test]
fn malformed_and_off_curve_proof_points_are_rejected() {
    let verifier = PreTransactionPoiVerifier::new()
        .unwrap_or_else(|error| panic!("embedded POI keys should prepare: {error}"));
    let fixture = ppoi_fixture("ppoi_3x3.json");
    let context = &fixture.public_context;
    let txid = parse_railgun_txid(&context.railgun_txid);
    let tree = UtxoTreeCoordinate::in_tree(context.input_tree);
    let nullifier_count = context.nullifiers.len();
    let commitment_count = context.commitments_out.len();

    let cases = [
        ("corrupt pi_a", {
            let mut changed = fixture.pre_tx_poi.clone();
            changed.snark_proof.pi_a[0] = "not-a-number".to_owned();
            changed
        }),
        ("off-curve pi_a", {
            let mut changed = fixture.pre_tx_poi.clone();
            changed.snark_proof.pi_a = ["1".to_owned(), "1".to_owned()];
            changed
        }),
        ("identity pi_a", {
            let mut changed = fixture.pre_tx_poi.clone();
            changed.snark_proof.pi_a = ["0".to_owned(), "0".to_owned()];
            changed
        }),
        ("off-curve pi_c", {
            let mut changed = fixture.pre_tx_poi.clone();
            changed.snark_proof.pi_c = ["1".to_owned(), "1".to_owned()];
            changed
        }),
        ("off-curve pi_b", {
            let mut changed = fixture.pre_tx_poi.clone();
            changed.snark_proof.pi_b =
                [["1".to_owned(), "0".to_owned()], ["1".to_owned(), "0".to_owned()]];
            changed
        }),
        ("off-subgroup pi_b", {
            let point = off_subgroup_g2_point();
            let mut changed = fixture.pre_tx_poi.clone();
            changed.snark_proof.pi_b = g2_proof_strings(&point);
            changed
        }),
        ("non-canonical pi_a decimal", {
            let mut changed = fixture.pre_tx_poi.clone();
            changed.snark_proof.pi_a[0] = bn254_scalar_field_modulus().to_string();
            changed
        }),
        ("non-canonical pi_a hex", {
            let mut changed = fixture.pre_tx_poi.clone();
            changed.snark_proof.pi_a[0] =
                format!("0x{}", hex::encode(BN254_SCALAR_FIELD_MODULUS_BYTES));
            changed
        }),
    ];

    for (name, changed_fixture) in cases {
        let proof = pre_tx_poi_from_fixture(&changed_fixture);
        let error = verifier
            .verify_fields(&txid, tree, nullifier_count, commitment_count, &proof)
            .err()
            .unwrap_or_else(|| panic!("{name}: malformed proof should fail"));
        assert!(
            matches!(error, PreTransactionPoiVerificationError::MalformedProof(_)),
            "{name}: expected MalformedProof, got {error:?}"
        );
    }
}

#[test]
fn base_field_modulus_coordinate_cases_are_malformed() {
    let verifier = PreTransactionPoiVerifier::new()
        .unwrap_or_else(|error| panic!("embedded POI keys should prepare: {error}"));
    let fixture = ppoi_fixture("ppoi_3x3.json");
    let context = &fixture.public_context;
    let txid = parse_railgun_txid(&context.railgun_txid);
    let tree = UtxoTreeCoordinate::in_tree(context.input_tree);

    for (name, value) in
        [("decimal", base_field_modulus().to_string()), ("hex", base_field_modulus_hex())]
    {
        let mut changed = fixture.pre_tx_poi.clone();
        changed.snark_proof.pi_a[0] = value;
        let proof = pre_tx_poi_from_fixture(&changed);
        let error = verifier
            .verify_fields(
                &txid,
                tree,
                context.nullifiers.len(),
                context.commitments_out.len(),
                &proof,
            )
            .err()
            .unwrap_or_else(|| panic!("base-field modulus {name} coordinate should fail"));
        assert_eq!(
            error,
            PreTransactionPoiVerificationError::MalformedProof("field element is not canonical"),
            "{name}"
        );
    }
}

#[test]
fn base_field_boundary_and_digit_caps() {
    let modulus = base_field_modulus();
    assert_eq!(modulus.to_string().len(), 77);
    assert_eq!(base_field_modulus_hex().len(), 2 + 64);

    assert_eq!(
        parse_canonical_field::<Fq>(&modulus.to_string()),
        Err("field element is not canonical")
    );
    assert_eq!(
        parse_canonical_field::<Fq>(&base_field_modulus_hex()),
        Err("field element is not canonical")
    );

    let below_modulus = &modulus - BigUint::from(1_u8);
    assert!(parse_canonical_field::<Fq>(&below_modulus.to_string()).is_ok());
    assert!(parse_canonical_field::<Fq>(&format!("0x{below_modulus:x}")).is_ok());

    let padded_hex = format!("0x{}1", "0".repeat(63));
    assert_eq!(parse_canonical_field::<Fq>(&padded_hex), Ok(Fq::one()));
    let padded_decimal = format!("{}1", "0".repeat(76));
    assert_eq!(parse_canonical_field::<Fq>(&padded_decimal), Ok(Fq::one()));

    assert_eq!(
        parse_canonical_field::<Fq>(&format!("0x{}1", "0".repeat(64))),
        Err("field element hex encoding exceeds maximum length")
    );
    assert_eq!(
        parse_canonical_field::<Fq>(&format!("{}1", "0".repeat(77))),
        Err("field element decimal encoding exceeds maximum length")
    );
}

#[test]
fn overlong_coordinate_encodings_are_rejected_before_conversion() {
    let verifier = PreTransactionPoiVerifier::new()
        .unwrap_or_else(|error| panic!("embedded POI keys should prepare: {error}"));
    let fixture = ppoi_fixture("ppoi_3x3.json");
    let context = &fixture.public_context;
    let txid = parse_railgun_txid(&context.railgun_txid);
    let tree = UtxoTreeCoordinate::in_tree(context.input_tree);

    let repeated = |pattern: &str, count: usize| pattern.repeat(count);
    let cases = [
        ("overlong decimal", repeated("9", 100_000), "decimal"),
        ("overlong hex", format!("0x{}", repeated("f", 100_000)), "hex"),
        ("long leading-zero decimal", format!("{}1", repeated("0", 100_000)), "decimal"),
        ("long leading-zero hex", format!("0x{}1", repeated("0", 100_000)), "hex"),
    ];

    for (name, value, encoding) in cases {
        let mut changed = fixture.pre_tx_poi.clone();
        changed.snark_proof.pi_a[0] = value;
        let proof = pre_tx_poi_from_fixture(&changed);
        let error = verifier
            .verify_fields(
                &txid,
                tree,
                context.nullifiers.len(),
                context.commitments_out.len(),
                &proof,
            )
            .err()
            .unwrap_or_else(|| panic!("{name}: overlong coordinate should fail"));
        assert_eq!(
            error,
            PreTransactionPoiVerificationError::MalformedProof(match encoding {
                "decimal" => "field element decimal encoding exceeds maximum length",
                _ => "field element hex encoding exceeds maximum length",
            }),
            "{name}"
        );
    }
}

#[test]
fn zero_padded_64_hex_digit_coordinates_still_verify() {
    let verifier = PreTransactionPoiVerifier::new()
        .unwrap_or_else(|error| panic!("embedded POI keys should prepare: {error}"));
    let fixture = ppoi_fixture("ppoi_3x3.json");
    let context = &fixture.public_context;
    let txid = parse_railgun_txid(&context.railgun_txid);
    let tree = UtxoTreeCoordinate::in_tree(context.input_tree);

    let mut changed = fixture.pre_tx_poi.clone();
    changed.snark_proof.pi_a = [
        zero_pad_hex_coordinate(&changed.snark_proof.pi_a[0]),
        zero_pad_hex_coordinate(&changed.snark_proof.pi_a[1]),
    ];
    changed.snark_proof.pi_b = [
        [
            zero_pad_hex_coordinate(&changed.snark_proof.pi_b[0][0]),
            zero_pad_hex_coordinate(&changed.snark_proof.pi_b[0][1]),
        ],
        [
            zero_pad_hex_coordinate(&changed.snark_proof.pi_b[1][0]),
            zero_pad_hex_coordinate(&changed.snark_proof.pi_b[1][1]),
        ],
    ];
    changed.snark_proof.pi_c = [
        zero_pad_hex_coordinate(&changed.snark_proof.pi_c[0]),
        zero_pad_hex_coordinate(&changed.snark_proof.pi_c[1]),
    ];
    let proof = pre_tx_poi_from_fixture(&changed);
    verifier
        .verify_fields(&txid, tree, context.nullifiers.len(), context.commitments_out.len(), &proof)
        .unwrap_or_else(|error| panic!("zero-padded proof coordinates should verify: {error}"));
}

#[test]
fn overlong_public_input_lists_are_rejected() {
    let verifier = PreTransactionPoiVerifier::new()
        .unwrap_or_else(|error| panic!("embedded POI keys should prepare: {error}"));
    let fixture = ppoi_fixture("ppoi_3x3.json");
    let context = &fixture.public_context;
    let txid = parse_railgun_txid(&context.railgun_txid);
    let tree = UtxoTreeCoordinate::in_tree(context.input_tree);

    let mut too_many_roots = fixture.pre_tx_poi.clone();
    let root = too_many_roots.poi_merkleroots[0].clone();
    too_many_roots.poi_merkleroots = vec![root; 4];
    let proof = pre_tx_poi_from_fixture(&too_many_roots);
    let error = verifier
        .verify_fields(&txid, tree, context.nullifiers.len(), context.commitments_out.len(), &proof)
        .err()
        .unwrap_or_else(|| panic!("overlong POI merkleroots should fail"));
    assert!(matches!(error, PreTransactionPoiVerificationError::MalformedPublicInputs(_)));

    let mut too_many_commitments = fixture.pre_tx_poi.clone();
    let commitment = too_many_commitments.blinded_commitments_out[0].clone();
    too_many_commitments.blinded_commitments_out = vec![commitment; 4];
    let proof = pre_tx_poi_from_fixture(&too_many_commitments);
    let error = verifier
        .verify_fields(&txid, tree, context.nullifiers.len(), context.commitments_out.len(), &proof)
        .err()
        .unwrap_or_else(|| panic!("overlong blinded commitments should fail"));
    assert!(matches!(error, PreTransactionPoiVerificationError::MalformedPublicInputs(_)));

    let full_fixture = ppoi_fixture("ppoi_13x13_unshield.json");
    let full_context = &full_fixture.public_context;
    let full_txid = parse_railgun_txid(&full_context.railgun_txid);
    let full_tree = UtxoTreeCoordinate::in_tree(full_context.input_tree);
    let mut full_too_many_roots = full_fixture.pre_tx_poi.clone();
    let roots = full_too_many_roots.poi_merkleroots.clone();
    full_too_many_roots.poi_merkleroots =
        (0..14).map(|index| roots[index % roots.len()].clone()).collect();
    let proof = pre_tx_poi_from_fixture(&full_too_many_roots);
    let error = verifier
        .verify_fields(
            &full_txid,
            full_tree,
            full_context.nullifiers.len(),
            full_context.commitments_out.len(),
            &proof,
        )
        .err()
        .unwrap_or_else(|| panic!("overlong 13x13 POI merkleroots should fail"));
    assert!(matches!(error, PreTransactionPoiVerificationError::MalformedPublicInputs(_)));
}

#[test]
fn noncanonical_roots_are_rejected() {
    let verifier = PreTransactionPoiVerifier::new()
        .unwrap_or_else(|error| panic!("embedded POI keys should prepare: {error}"));
    let fixture = ppoi_fixture("ppoi_3x3.json");
    let context = &fixture.public_context;
    let txid = parse_railgun_txid(&context.railgun_txid);
    let tree = UtxoTreeCoordinate::in_tree(context.input_tree);

    let mut noncanonical_txid_root = fixture.pre_tx_poi.clone();
    noncanonical_txid_root.txid_merkleroot =
        format!("0x{}", hex::encode(BN254_SCALAR_FIELD_MODULUS_BYTES));
    let proof = pre_tx_poi_from_fixture(&noncanonical_txid_root);
    let error = verifier
        .verify_fields(&txid, tree, context.nullifiers.len(), context.commitments_out.len(), &proof)
        .err()
        .unwrap_or_else(|| panic!("non-canonical txid root should fail"));
    assert!(matches!(error, PreTransactionPoiVerificationError::MalformedPublicInputs(_)));

    let mut noncanonical_poi_root = fixture.pre_tx_poi.clone();
    noncanonical_poi_root.poi_merkleroots =
        vec![format!("0x{}", hex::encode(BN254_SCALAR_FIELD_MODULUS_BYTES))];
    let proof = pre_tx_poi_from_fixture(&noncanonical_poi_root);
    let error = verifier
        .verify_fields(&txid, tree, context.nullifiers.len(), context.commitments_out.len(), &proof)
        .err()
        .unwrap_or_else(|| panic!("non-canonical POI root should fail"));
    assert!(matches!(error, PreTransactionPoiVerificationError::MalformedPublicInputs(_)));
}

#[test]
fn wrong_circuit_shape_fails_verification() {
    let verifier = PreTransactionPoiVerifier::new()
        .unwrap_or_else(|error| panic!("embedded POI keys should prepare: {error}"));
    let fixture = ppoi_fixture("ppoi_3x3.json");
    let context = &fixture.public_context;
    let txid = parse_railgun_txid(&context.railgun_txid);
    let tree = UtxoTreeCoordinate::in_tree(context.input_tree);
    let proof = pre_tx_poi_from_fixture(&fixture.pre_tx_poi);

    let error = verifier
        .verify_fields(&txid, tree, context.nullifiers.len(), 4, &proof)
        .err()
        .unwrap_or_else(|| panic!("3x3 proof under 13x13 shape should fail"));
    assert_eq!(error, PreTransactionPoiVerificationError::ProofVerificationFailed);

    let full_fixture = ppoi_fixture("ppoi_13x13_unshield.json");
    let full_context = &full_fixture.public_context;
    let full_txid = parse_railgun_txid(&full_context.railgun_txid);
    let full_tree = UtxoTreeCoordinate::in_tree(full_context.input_tree);
    let full_proof = pre_tx_poi_from_fixture(&full_fixture.pre_tx_poi);
    let error = verifier
        .verify_fields(&full_txid, full_tree, 1, 1, &full_proof)
        .err()
        .unwrap_or_else(|| panic!("13x13 proof under 3x3 shape should fail"));
    assert_eq!(error, PreTransactionPoiVerificationError::ProofVerificationFailed);
}

#[test]
fn verification_key_parser_rejects_nonstandard_third_coordinates() {
    let g1 = G1Affine::generator();
    let g1_x = fq_decimal(g1.x);
    let g1_y = fq_decimal(g1.y);
    assert!(vkey_g1(&[g1_x.clone(), g1_y.clone(), "1".to_owned()]).is_ok());
    assert!(vkey_g1(&[g1_x, g1_y, "2".to_owned()]).is_err());
    assert!(vkey_g1(&["1".to_owned(), "1".to_owned(), "1".to_owned()]).is_err());

    let g2 = G2Affine::generator();
    let g2_x = fq2_strings(g2.x);
    let g2_y = fq2_strings(g2.y);
    assert!(vkey_g2(&[g2_x.clone(), g2_y.clone(), ["1".to_owned(), "0".to_owned()]]).is_ok());
    assert!(vkey_g2(&[g2_x, g2_y, ["1".to_owned(), "1".to_owned()]]).is_err());
}

#[test]
fn public_helper_derives_leaf_for_calldata() {
    let fixture = engine_fixture();
    let case = &fixture.cases[0];
    let call = decode(&decode_hex_bytes(&case.calldata))
        .unwrap_or_else(|error| panic!("calldata should decode: {error}"));
    let ids = call
        .v2_transaction_ids()
        .unwrap_or_else(|error| panic!("txids should derive: {error}"))
        .unwrap_or_else(|| panic!("calldata should expose v2 transaction ids"));
    let leaf = derive_pre_transaction_poi_leaf_hash(&ids[0])
        .unwrap_or_else(|error| panic!("leaf should derive: {error}"));
    assert_eq!(
        leaf.hash().as_bytes(),
        &decode_hex32("136f24c883d58d7130d8e001a043bad3b2b09a36104bec5b6a0f8181b7d0fa70")
    );
}

#[derive(Deserialize)]
struct SepoliaRequest {
    calldata: String,
    #[serde(rename = "preTransactionPOIsPerTxidLeafPerList")]
    bundle: BTreeMap<String, BTreeMap<String, EngineProofFixture>>,
}

#[test]
fn mined_sepolia_request_verifies_from_calldata() {
    let verifier = PreTransactionPoiVerifier::new()
        .unwrap_or_else(|error| panic!("keys should prepare: {error}"));

    let cases = [
        (
            "unshield_tx7702.json",
            include_str!("../../testdata/sepolia/unshield_tx7702.json"),
            &[(9_usize, 3_usize)][..],
        ),
        (
            "multi_pure_unshield.json",
            include_str!("../../testdata/sepolia/multi_pure_unshield.json"),
            &[(1, 2), (1, 1)][..],
        ),
        (
            "unshield_common.json",
            include_str!("../../testdata/sepolia/unshield_common.json"),
            &[(1, 3)][..],
        ),
    ];

    for (name, raw, expected_counts) in cases {
        let request: SepoliaRequest = serde_json::from_str(raw)
            .unwrap_or_else(|error| panic!("{name}: Sepolia request should parse: {error}"));
        let call = decode(&decode_hex_bytes(&request.calldata))
            .unwrap_or_else(|error| panic!("{name}: Sepolia calldata should decode: {error}"));
        let ids = call
            .v2_transaction_ids()
            .unwrap_or_else(|error| panic!("{name}: txids should derive: {error}"))
            .unwrap_or_else(|| panic!("{name}: V2 calldata should expose transaction ids"));
        let counts: Vec<(usize, usize)> =
            ids.iter().map(|id| (id.nullifier_count(), id.commitment_count())).collect();
        assert_eq!(counts, expected_counts, "{name}: nullifier and commitment counts");

        let entries = request
            .bundle
            .values()
            .next()
            .unwrap_or_else(|| panic!("{name}: bundle should have a list"));
        assert_eq!(ids.len(), entries.len(), "{name}: bundle entry count");

        for id in ids {
            let leaf = derive_pre_transaction_poi_leaf_hash(id)
                .unwrap_or_else(|error| panic!("{name}: leaf should derive: {error}"));
            let entry = entries
                .get(&hex::encode(leaf.hash().as_bytes()))
                .unwrap_or_else(|| panic!("{name}: bundle should hold the derived leaf"));
            assert_eq!(
                verifier.verify(id, &engine_proof_to_pre_tx_poi(entry)),
                Ok(()),
                "{name}: mined proof should verify"
            );
        }
    }
}
