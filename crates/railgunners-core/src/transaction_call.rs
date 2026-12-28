//! Pure decoders for supported RAILGUN transaction calldata.
//!
//! This module understands the exact ABI shape of the supported contract
//! entrypoints and projects their output material onto the existing SDK
//! transaction types so callers can classify payments without duplicating ABI
//! or cryptography:
//!
//! - V2 [`RailgunSmartWallet.transact`](https://github.com/Railgun-Community/engine)
//!   (`0xd8ae136a`)
//! - V2 `RelayAdapt.relay` (`0x28223a77`)
//! - V3 `PoseidonMerkleVerifier.execute` (`0x3474c6fe`)
//! - `RelayAdapt7702.execute`, current four-argument and legacy three-argument
//!   forms. The argument shape is pinned by the engine 9.9.1 `RelayAdapt7702`
//!   ABI; `multicall` is not a RAILGUN transaction entrypoint and stays
//!   unsupported.
//!
//! # Output projections
//!
//! [`decode`] returns a [`Call`] carrying the decoded [`CallKind`] and an
//! ordered list of [`VersionedTransaction`] output projections. Each projection
//! keeps commitment hashes and commitment ciphertext entries in their original
//! array order. Relay actions, V3 shield requests, global bound params, proofs,
//! and unshield preimages are parsed for strict ABI validation but are not
//! exposed: this is deliberately not a lossless call serializer. Two
//! exceptions report calldata facts that the minimal projections omit:
//! [`Call::v2_transaction_ids`] returns each inner V2 transaction's Railgun
//! txid and input UTXO tree in calldata order, with txid derivation failures
//! reported by that accessor rather than by [`decode`], and
//! [`Call::relay_adapt_7702_floors`] reports the proof-bound gas-price floors
//! and the action gas-limit floor of a `RelayAdapt7702.execute` call at full
//! ABI width.
//!
//! Decoding is ABI-structural. It performs no proof verification, no contract
//! execution semantics, no destination authorization, and no fee or decryption
//! policy. Empty commitment arrays, empty ciphertext arrays, and mismatched
//! counts are preserved so callers can classify missing output material
//! themselves.
//!
//! # Strictness
//!
//! A supported selector is accepted only when the payload decodes with
//! canonical ABI rules and re-encodes to byte-identical input. Trailing bytes,
//! non-canonical offsets, and non-zero padding are therefore rejected.

use core::fmt;

use alloy_sol_types::{SolCall, SolValue};
use num_bigint::BigUint;
use railgunners_types::{
    BoundParamsHash, DecodedCommitmentCiphertextV2, DecodedCommitmentCiphertextV3, NoteCommitment,
    Nullifier, RailgunTxid, TxidVersion, UtxoTreeCoordinate, V2Transaction,
    V2TransactionBoundParams, V3Transaction, V3TransactionBoundParams,
    V3TransactionBoundParamsLocal, VersionedTransaction, bn254_scalar_field_modulus,
};
use sha3::{Digest, Keccak256};

use crate::{RailgunTxidError, derive_railgun_txid};

/// Supported RAILGUN transaction call kinds.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum CallKind {
    /// V2 `transact(Transaction[])` on the Railgun smart wallet.
    V2Transact,
    /// V2 `relay(Transaction[], ActionData)` on the `RelayAdapt` contract.
    V2Relay,
    /// V3 `execute(Transaction[], ShieldRequest[], GlobalBoundParams, ShieldCiphertext)`.
    V3Execute,
    /// `RelayAdapt7702.execute` over V2 transactions, current or legacy form.
    RelayAdapt7702Execute,
}

/// Error returned when transaction-call decoding fails.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    /// The input is too short to contain a four-byte function selector.
    ShortInput {
        /// Number of bytes supplied.
        length: usize,
    },
    /// The selector does not match any supported call, including 7702
    /// `multicall` entrypoints.
    UnsupportedSelector {
        /// The unsupported selector bytes.
        selector: [u8; 4],
    },
    /// The payload did not decode as canonical ABI for the matched selector.
    ///
    /// This covers malformed, truncated, non-canonical, or trailing data.
    MalformedAbi,
    /// A decoded commitment value was not a valid BN254 scalar field element.
    InvalidCommitment {
        /// Index of the transaction carrying the commitment.
        transaction_index: usize,
        /// Index of the invalid commitment within the transaction.
        commitment_index: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ShortInput { length } => {
                write!(formatter, "transaction call input is too short: {length} bytes")
            }
            Self::UnsupportedSelector { selector } => write!(
                formatter,
                "unsupported transaction call selector 0x{}",
                encode_hex(selector)
            ),
            Self::MalformedAbi => {
                formatter.write_str("malformed or non-canonical transaction call abi payload")
            }
            Self::InvalidCommitment { transaction_index, commitment_index } => write!(
                formatter,
                "commitment {commitment_index} in transaction {transaction_index} is not a valid field element"
            ),
        }
    }
}

impl std::error::Error for Error {}

/// Error returned when V2 Railgun txid extraction fails for structurally valid calldata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum V2TransactionIdsError {
    /// A decoded nullifier value was not a valid BN254 scalar field element.
    InvalidNullifier {
        /// Index of the transaction carrying the nullifier.
        transaction_index: usize,
        /// Index of the invalid nullifier within the transaction.
        nullifier_index: usize,
    },
    /// A decoded commitment value was not a valid BN254 scalar field element.
    InvalidCommitment {
        /// Index of the transaction carrying the commitment.
        transaction_index: usize,
        /// Index of the invalid commitment within the transaction.
        commitment_index: usize,
    },
    /// Railgun txid derivation failed for a decoded V2 transaction.
    TxidDerivation(RailgunTxidError),
}

impl fmt::Display for V2TransactionIdsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidNullifier { transaction_index, nullifier_index } => write!(
                formatter,
                "nullifier {nullifier_index} in transaction {transaction_index} is not a valid field element"
            ),
            Self::InvalidCommitment { transaction_index, commitment_index } => write!(
                formatter,
                "commitment {commitment_index} in transaction {transaction_index} is not a valid field element"
            ),
            Self::TxidDerivation(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for V2TransactionIdsError {}

/// Execution floors committed by a `RelayAdapt7702.execute` call.
///
/// Both values are read from the decoded calldata at full ABI width. They are
/// structural facts about the call, not an admission or fee policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayAdapt7702Floors {
    proof_min_gas_prices: Vec<u128>,
    action_min_gas_limit: BigUint,
}

impl RelayAdapt7702Floors {
    /// Returns each transaction's proof-bound `uint72 minGasPrice`, in wei,
    /// in original calldata order.
    #[must_use]
    pub fn proof_min_gas_prices(&self) -> &[u128] {
        &self.proof_min_gas_prices
    }

    /// Returns the `uint256 minGasLimit` of the call's `ActionData`.
    #[must_use]
    pub const fn action_min_gas_limit(&self) -> &BigUint {
        &self.action_min_gas_limit
    }
}

/// Canonical identity of one inner V2 RAILGUN transaction.
///
/// The txid and input tree are derived from the decoded calldata transaction
/// at full contract ABI width.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct V2TransactionId {
    railgun_txid: RailgunTxid,
    utxo_tree_in: UtxoTreeCoordinate,
    nullifier_count: usize,
    commitment_count: usize,
}

impl V2TransactionId {
    /// Returns the canonical RAILGUN transaction ID.
    #[must_use]
    pub const fn railgun_txid(&self) -> &RailgunTxid {
        &self.railgun_txid
    }

    /// Returns the input UTXO tree from `boundParams.treeNumber`.
    #[must_use]
    pub const fn utxo_tree_in(&self) -> UtxoTreeCoordinate {
        self.utxo_tree_in
    }

    /// Returns the number of nullifiers in the decoded transaction.
    #[must_use]
    pub const fn nullifier_count(&self) -> usize {
        self.nullifier_count
    }

    /// Returns the number of commitments in the decoded transaction, including
    /// an unshield output when the transaction has one.
    #[must_use]
    pub const fn commitment_count(&self) -> usize {
        self.commitment_count
    }
}

/// A decoded supported transaction call projected onto SDK transaction types.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Call {
    kind: CallKind,
    transactions: Vec<VersionedTransaction>,
    v2_transaction_ids: Option<Result<Vec<V2TransactionId>, V2TransactionIdsError>>,
    relay_adapt_7702_floors: Option<RelayAdapt7702Floors>,
}

impl Call {
    /// Returns the decoded call kind.
    #[must_use]
    pub const fn kind(&self) -> CallKind {
        self.kind
    }

    /// Returns each inner V2 transaction's Railgun txid and input UTXO tree in
    /// calldata order.
    ///
    /// Returns `Ok(None)` for every V3 call. For a V2 call, returns
    /// `Ok(Some(ids))` when every inner transaction's txid can be derived, or
    /// `Err` when structurally valid calldata cannot produce a canonical txid
    /// (for example a non-field nullifier or more than 13 nullifiers or
    /// commitments). Decoding does not depend on txid derivability, so existing
    /// projections and 7702 floors remain available when this returns `Err`.
    ///
    /// The bound-params hash is computed from the decoded calldata tuple in the
    /// deployed contract ABI form, so `uint72 minGasPrice` values above the
    /// normalized `uint48` domain model are preserved without truncation.
    ///
    /// # Errors
    ///
    /// Returns [`V2TransactionIdsError::InvalidNullifier`] when a nullifier is
    /// not a valid field element, or [`V2TransactionIdsError::TxidDerivation`]
    /// when the transaction cannot produce a canonical txid (including more
    /// than 13 nullifiers or commitments).
    pub fn v2_transaction_ids(&self) -> Result<Option<&[V2TransactionId]>, V2TransactionIdsError> {
        match &self.v2_transaction_ids {
            None => Ok(None),
            Some(Ok(ids)) => Ok(Some(ids.as_slice())),
            Some(Err(error)) => Err(error.clone()),
        }
    }

    /// Returns the execution floors of a [`CallKind::RelayAdapt7702Execute`]
    /// call, or `None` for every other call kind.
    #[must_use]
    pub const fn relay_adapt_7702_floors(&self) -> Option<&RelayAdapt7702Floors> {
        self.relay_adapt_7702_floors.as_ref()
    }

    /// Returns transaction output projections in original calldata order.
    #[must_use]
    pub fn transactions(&self) -> &[VersionedTransaction] {
        &self.transactions
    }

    /// Consumes the call and returns its owned transaction projections.
    #[must_use]
    pub fn into_transactions(self) -> Vec<VersionedTransaction> {
        self.transactions
    }
}

/// Decodes supported RAILGUN transaction calldata into ordered output projections.
///
/// Supported selectors are V2 `transact` (`0xd8ae136a`), V2 `relay`
/// (`0x28223a77`), V3 `execute` (`0x3474c6fe`), and `RelayAdapt7702.execute` in
/// its current four-argument and legacy three-argument forms. The function
/// match is exact; unknown selectors, including 7702 `multicall`, are rejected.
///
/// The full ABI payload is decoded and re-encoded for byte-identical equality
/// before projection. Commitment hashes and commitment ciphertext entries keep
/// their original batch order, and empty or missing entries stay observable for
/// caller-side classification.
///
/// # Errors
///
/// Returns [`Error::ShortInput`] when fewer than four selector bytes are
/// present, [`Error::UnsupportedSelector`] for an unmatched selector,
/// [`Error::MalformedAbi`] when the payload is not canonical ABI for the matched
/// selector, or [`Error::InvalidCommitment`] when a commitment is not a valid
/// field element.
pub fn decode(input: &[u8]) -> Result<Call, Error> {
    let selector = input
        .get(..SELECTOR_LENGTH)
        .ok_or(Error::ShortInput { length: input.len() })?
        .try_into()
        .map_err(|_| Error::ShortInput { length: input.len() })?;
    let arguments = &input[SELECTOR_LENGTH..];

    if selector == abi::transactCall::SELECTOR {
        let call = abi::transactCall::abi_decode_raw_validate(arguments)
            .map_err(|_| Error::MalformedAbi)?;
        validate_reencoding(&call, arguments)?;
        let transactions = project_v2(&call._transactions)?;
        let v2_transaction_ids = Some(v2_transaction_ids(&call._transactions));

        return Ok(Call {
            kind: CallKind::V2Transact,
            transactions,
            v2_transaction_ids,
            relay_adapt_7702_floors: None,
        });
    }

    if selector == abi::relayCall::SELECTOR {
        let call =
            abi::relayCall::abi_decode_raw_validate(arguments).map_err(|_| Error::MalformedAbi)?;
        validate_reencoding(&call, arguments)?;
        let transactions = project_v2(&call._transactions)?;
        let v2_transaction_ids = Some(v2_transaction_ids(&call._transactions));

        return Ok(Call {
            kind: CallKind::V2Relay,
            transactions,
            v2_transaction_ids,
            relay_adapt_7702_floors: None,
        });
    }

    if selector == abi::executeCall::SELECTOR {
        let call = abi::executeCall::abi_decode_raw_validate(arguments)
            .map_err(|_| Error::MalformedAbi)?;
        validate_reencoding(&call, arguments)?;
        let transactions = project_v3(&call._transactions)?;

        return Ok(Call {
            kind: CallKind::V3Execute,
            transactions,
            v2_transaction_ids: None,
            relay_adapt_7702_floors: None,
        });
    }

    if selector == abi_7702::execute_0Call::SELECTOR {
        let call = abi_7702::execute_0Call::abi_decode_raw_validate(arguments)
            .map_err(|_| Error::MalformedAbi)?;
        validate_reencoding(&call, arguments)?;
        let v2_transactions = abi_v2_transactions_from_7702(&call._transactions)?;
        let transactions = project_v2(&v2_transactions)?;
        let v2_transaction_ids = Some(v2_transaction_ids(&v2_transactions));
        let relay_adapt_7702_floors =
            Some(relay_adapt_7702_floors(&call._transactions, &call._actionData));

        return Ok(Call {
            kind: CallKind::RelayAdapt7702Execute,
            transactions,
            v2_transaction_ids,
            relay_adapt_7702_floors,
        });
    }

    if selector == abi_7702::execute_1Call::SELECTOR {
        let call = abi_7702::execute_1Call::abi_decode_raw_validate(arguments)
            .map_err(|_| Error::MalformedAbi)?;
        validate_reencoding(&call, arguments)?;
        let v2_transactions = abi_v2_transactions_from_7702(&call._transactions)?;
        let transactions = project_v2(&v2_transactions)?;
        let v2_transaction_ids = Some(v2_transaction_ids(&v2_transactions));
        let relay_adapt_7702_floors =
            Some(relay_adapt_7702_floors(&call._transactions, &call._actionData));

        return Ok(Call {
            kind: CallKind::RelayAdapt7702Execute,
            transactions,
            v2_transaction_ids,
            relay_adapt_7702_floors,
        });
    }

    Err(Error::UnsupportedSelector { selector })
}

const SELECTOR_LENGTH: usize = 4;

fn validate_reencoding<T: SolCall>(call: &T, arguments: &[u8]) -> Result<(), Error> {
    let mut encoded = Vec::with_capacity(arguments.len());
    call.abi_encode_raw(&mut encoded);

    if encoded.as_slice() == arguments { Ok(()) } else { Err(Error::MalformedAbi) }
}

fn commitment_from_bytes(
    bytes: &[u8; 32],
    transaction_index: usize,
    commitment_index: usize,
) -> Result<NoteCommitment, Error> {
    NoteCommitment::new(BigUint::from_bytes_be(bytes))
        .map_err(|_| Error::InvalidCommitment { transaction_index, commitment_index })
}

fn relay_adapt_7702_floors(
    transactions: &[abi_7702::TransactionV2],
    action_data: &abi_7702::ActionData,
) -> RelayAdapt7702Floors {
    RelayAdapt7702Floors {
        proof_min_gas_prices: transactions
            .iter()
            .map(|transaction| transaction.boundParams.minGasPrice.to::<u128>())
            .collect(),
        action_min_gas_limit: BigUint::from_bytes_be(&action_data.minGasLimit.to_be_bytes::<32>()),
    }
}

/// Projects the 7702 `Transaction[]` field, whose tuple shape is identical to
/// the V2 transaction struct.
fn abi_v2_transactions_from_7702(
    transactions: &[abi_7702::TransactionV2],
) -> Result<Vec<abi::TransactionV2>, Error> {
    transactions
        .iter()
        .map(|transaction| {
            abi::TransactionV2::abi_decode_params_validate(&transaction.abi_encode_params())
                .map_err(|_| Error::MalformedAbi)
        })
        .collect()
}

fn v2_transaction_ids(
    transactions: &[abi::TransactionV2],
) -> Result<Vec<V2TransactionId>, V2TransactionIdsError> {
    transactions
        .iter()
        .enumerate()
        .map(|(transaction_index, transaction)| {
            let nullifiers = transaction
                .nullifiers
                .iter()
                .enumerate()
                .map(|(nullifier_index, bytes)| {
                    Nullifier::new(BigUint::from_bytes_be(bytes.as_slice())).map_err(|_| {
                        V2TransactionIdsError::InvalidNullifier {
                            transaction_index,
                            nullifier_index,
                        }
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let commitments = transaction
                .commitments
                .iter()
                .enumerate()
                .map(|(commitment_index, bytes)| {
                    NoteCommitment::new(BigUint::from_bytes_be(bytes.as_slice())).map_err(|_| {
                        V2TransactionIdsError::InvalidCommitment {
                            transaction_index,
                            commitment_index,
                        }
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let bound_params_hash = v2_bound_params_hash(&transaction.boundParams);
            let railgun_txid = derive_railgun_txid(&nullifiers, &commitments, &bound_params_hash)
                .map_err(V2TransactionIdsError::TxidDerivation)?;

            Ok(V2TransactionId {
                railgun_txid,
                utxo_tree_in: UtxoTreeCoordinate::in_tree(transaction.boundParams.treeNumber),
                nullifier_count: transaction.nullifiers.len(),
                commitment_count: transaction.commitments.len(),
            })
        })
        .collect()
}

/// Hashes the decoded calldata bound params in the deployed contract ABI form.
///
/// The deployed tuple uses `uint72 minGasPrice`, while the normalized V2
/// domain model is capped at `uint48`. Encoding the decoded tuple directly
/// keeps values above `uint48` intact; both Solidity widths pad to one 32-byte
/// ABI word, so in-range values hash identically to the normalized model.
fn v2_bound_params_hash(bound_params: &abi::BoundParamsV2) -> BoundParamsHash {
    let digest = Keccak256::digest(bound_params.abi_encode());
    let reduced = BigUint::from_bytes_be(&digest) % bn254_scalar_field_modulus();
    let bytes = reduced.to_bytes_be();
    let mut padded = [0_u8; 32];
    let start = 32 - bytes.len();
    padded[start..].copy_from_slice(&bytes);
    BoundParamsHash::new(padded)
}

fn project_v2(transactions: &[abi::TransactionV2]) -> Result<Vec<VersionedTransaction>, Error> {
    transactions
        .iter()
        .enumerate()
        .map(|(transaction_index, transaction)| {
            let commitments = transaction
                .commitments
                .iter()
                .enumerate()
                .map(|(commitment_index, bytes)| {
                    commitment_from_bytes(bytes, transaction_index, commitment_index)
                })
                .collect::<Result<Vec<_>, _>>()?;
            let commitment_ciphertext = transaction
                .boundParams
                .commitmentCiphertext
                .iter()
                .map(|entry| {
                    DecodedCommitmentCiphertextV2::new(
                        [
                            entry.ciphertext[0].0,
                            entry.ciphertext[1].0,
                            entry.ciphertext[2].0,
                            entry.ciphertext[3].0,
                        ],
                        entry.blindedSenderViewingKey.0,
                        entry.blindedReceiverViewingKey.0,
                        entry.annotationData.to_vec(),
                        entry.memo.to_vec(),
                    )
                })
                .collect();

            Ok(VersionedTransaction::V2(V2Transaction::new(
                TxidVersion::V2PoseidonMerkle,
                commitments,
                V2TransactionBoundParams::new(commitment_ciphertext),
            )))
        })
        .collect()
}

fn project_v3(transactions: &[abi::TransactionV3]) -> Result<Vec<VersionedTransaction>, Error> {
    transactions
        .iter()
        .enumerate()
        .map(|(transaction_index, transaction)| {
            let commitments = transaction
                .commitments
                .iter()
                .enumerate()
                .map(|(commitment_index, bytes)| {
                    commitment_from_bytes(bytes, transaction_index, commitment_index)
                })
                .collect::<Result<Vec<_>, _>>()?;
            let commitment_ciphertext = transaction
                .boundParams
                .commitmentCiphertext
                .iter()
                .map(|entry| {
                    DecodedCommitmentCiphertextV3::new(
                        entry.ciphertext.to_vec(),
                        entry.blindedSenderViewingKey.0,
                        entry.blindedReceiverViewingKey.0,
                    )
                })
                .collect();

            Ok(VersionedTransaction::V3(V3Transaction::new(
                TxidVersion::V3PoseidonMerkle,
                commitments,
                V3TransactionBoundParams::new(V3TransactionBoundParamsLocal::new(
                    commitment_ciphertext,
                )),
            )))
        })
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        encoded.push(HEX[usize::from(byte >> 4)] as char);
        encoded.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    encoded
}

/// Pinned ABI structs for the supported calldata shapes.
///
/// The full structs are required for canonical decode and byte-identical
/// re-encoding, but stay private so no `alloy` types leak through the public
/// API.
mod abi {
    use alloy_sol_types::sol;

    sol! {
        struct G1Point {
            uint256 x;
            uint256 y;
        }

        struct G2Point {
            uint256[2] x;
            uint256[2] y;
        }

        struct Proof {
            G1Point a;
            G2Point b;
            G1Point c;
        }

        struct TokenData {
            uint8 tokenType;
            address tokenAddress;
            uint256 tokenSubID;
        }

        struct UnshieldPreimage {
            bytes32 npk;
            TokenData token;
            uint120 value;
        }

        struct CommitmentCiphertextV2 {
            bytes32[4] ciphertext;
            bytes32 blindedSenderViewingKey;
            bytes32 blindedReceiverViewingKey;
            bytes annotationData;
            bytes memo;
        }

        struct BoundParamsV2 {
            uint16 treeNumber;
            uint72 minGasPrice;
            uint8 unshield;
            uint64 chainID;
            address adaptContract;
            bytes32 adaptParams;
            CommitmentCiphertextV2[] commitmentCiphertext;
        }

        struct TransactionV2 {
            Proof proof;
            bytes32 merkleRoot;
            bytes32[] nullifiers;
            bytes32[] commitments;
            BoundParamsV2 boundParams;
            UnshieldPreimage unshieldPreimage;
        }

        struct ActionCall {
            address to;
            bytes data;
            uint256 value;
        }

        struct ActionData {
            bytes31 random;
            bool requireSuccess;
            uint256 minGasLimit;
            ActionCall[] calls;
        }

        struct CommitmentCiphertextV3 {
            bytes ciphertext;
            bytes32 blindedSenderViewingKey;
            bytes32 blindedReceiverViewingKey;
        }

        struct BoundParamsV3Local {
            uint32 treeNumber;
            CommitmentCiphertextV3[] commitmentCiphertext;
        }

        struct TransactionV3 {
            Proof proof;
            bytes32 merkleRoot;
            bytes32[] nullifiers;
            bytes32[] commitments;
            BoundParamsV3Local boundParams;
            UnshieldPreimage unshieldPreimage;
        }

        struct ShieldCiphertext {
            bytes32[3] encryptedBundle;
            bytes32 shieldKey;
        }

        struct ShieldRequest {
            ShieldCiphertext ciphertext;
            UnshieldPreimage preimage;
        }

        struct GlobalBoundParams {
            uint128 minGasPrice;
            uint128 chainID;
            bytes senderCiphertext;
            address to;
            bytes data;
        }

        function transact(TransactionV2[] _transactions) external payable;

        function relay(TransactionV2[] _transactions, ActionData _actionData) external payable;

        function execute(
            TransactionV3[] _transactions,
            ShieldRequest[] _shieldRequests,
            GlobalBoundParams _globalBoundParams,
            ShieldCiphertext _unshieldChangeCiphertext
        ) external;
    }
}

/// Pinned `RelayAdapt7702` ABI, current and legacy `execute` forms.
///
/// The two forms are declared as overloads so both keep the on-chain
/// `execute` selector while exposing distinct call types. The current form is
/// declared first and therefore generates `execute_0Call`. The `Transaction`
/// struct is the V2 RAILGUN transaction shape, redeclared here because
/// `sol!` resolves structs within its own invocation.
mod abi_7702 {
    use alloy_sol_types::sol;

    sol! {
        struct G1Point {
            uint256 x;
            uint256 y;
        }

        struct G2Point {
            uint256[2] x;
            uint256[2] y;
        }

        struct Proof {
            G1Point a;
            G2Point b;
            G1Point c;
        }

        struct TokenData {
            uint8 tokenType;
            address tokenAddress;
            uint256 tokenSubID;
        }

        struct UnshieldPreimage {
            bytes32 npk;
            TokenData token;
            uint120 value;
        }

        struct CommitmentCiphertextV2 {
            bytes32[4] ciphertext;
            bytes32 blindedSenderViewingKey;
            bytes32 blindedReceiverViewingKey;
            bytes annotationData;
            bytes memo;
        }

        struct BoundParamsV2 {
            uint16 treeNumber;
            uint72 minGasPrice;
            uint8 unshield;
            uint64 chainID;
            address adaptContract;
            bytes32 adaptParams;
            CommitmentCiphertextV2[] commitmentCiphertext;
        }

        struct TransactionV2 {
            Proof proof;
            bytes32 merkleRoot;
            bytes32[] nullifiers;
            bytes32[] commitments;
            BoundParamsV2 boundParams;
            UnshieldPreimage unshieldPreimage;
        }

        struct ActionCall {
            address to;
            bytes data;
            uint256 value;
        }

        struct ActionData {
            bool requireSuccess;
            uint256 minGasLimit;
            ActionCall[] calls;
        }

        function execute(
            TransactionV2[] _transactions,
            ActionData _actionData,
            uint256 _nonce,
            bytes _signature
        ) external payable;

        function execute(
            TransactionV2[] _transactions,
            ActionData _actionData,
            bytes _signature
        ) external payable;
    }
}

#[cfg(test)]
mod tests {
    use alloy_sol_types::SolCall;
    use num_bigint::BigUint;
    use railgunners_types::{
        BlindedViewingPublicKey, MasterPublicKey, NoteCommitment, NoteParty, NotePerspective,
        RailgunTxid, TxidVersion, UtxoTreeCoordinate, VersionedCommitmentCiphertext,
        VersionedTransaction, ViewingPrivateKey, ViewingPublicKey,
    };

    use alloy_primitives::{FixedBytes, U256};

    use super::{CallKind, Error, SELECTOR_LENGTH, V2TransactionIdsError, abi, abi_7702, decode};
    use crate::{
        NoteReconstructionError, RailgunTxidError, TransactionCommitmentError, V2CiphertextError,
        V3CiphertextError, decrypt_v2_ciphertext, decrypt_v3_ciphertext,
        derive_shared_symmetric_key, extract_commitment_summary, reconstruct_v2_note,
        reconstruct_v3_note,
    };

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureFile {
        selectors: Selectors,
        note: NoteFixture,
        v2_accepted: Case,
        v2_relay_accepted: Case,
        v2_two_transactions: TwoTransactions,
        v2_empty: Case,
        v2_missing_output: Case,
        v2_invalid_commitment: Case,
        v3_accepted: V3Case,
        relay_adapt7702_current: Case,
        relay_adapt7702_legacy: Case,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Selectors {
        v2_transact: String,
        v2_relay: String,
        v3_execute: String,
        relay_adapt7702_current: String,
        relay_adapt7702_legacy: String,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct NoteFixture {
        receiver_master_public_key: String,
        receiver_viewing_private_key: String,
        receiver_viewing_public_key: String,
        commitment: String,
        shared_key: String,
        blinded_sender_viewing_key: String,
        blinded_receiver_viewing_key: String,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Case {
        calldata: String,
        #[serde(default)]
        commitment: Option<String>,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct TwoTransactions {
        calldata: String,
        commitments: Vec<String>,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct V3Case {
        calldata: String,
        commitment: String,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct RailgunTxidsFixture {
        relays: Vec<TxidCase>,
        fixtures: Vec<TxidCase>,
        uint72_min_gas_price_case: TxidCase,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct TxidCase {
        name: String,
        calldata: String,
        transactions: Vec<ExpectedV2TransactionId>,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ExpectedV2TransactionId {
        railgun_txid: String,
        utxo_tree_in: u16,
    }

    fn fixtures() -> FixtureFile {
        serde_json::from_str(include_str!("../testdata/transaction_call/fixtures.json"))
            .unwrap_or_else(|error| panic!("transaction_call fixtures should parse: {error}"))
    }

    fn railgun_txid_fixtures() -> RailgunTxidsFixture {
        serde_json::from_str(include_str!("../testdata/transaction_call/railgun-txids.json"))
            .unwrap_or_else(|error| panic!("railgun txid fixtures should parse: {error}"))
    }

    fn hex_bytes(value: &str) -> Vec<u8> {
        let trimmed = value.strip_prefix("0x").unwrap_or(value);
        assert_eq!(trimmed.len() % 2, 0, "hex input has unexpected odd length");

        let mut bytes = Vec::with_capacity(trimmed.len() / 2);
        for chunk in trimmed.as_bytes().chunks_exact(2) {
            let high =
                (chunk[0] as char).to_digit(16).unwrap_or_else(|| panic!("invalid hex nibble"));
            let low =
                (chunk[1] as char).to_digit(16).unwrap_or_else(|| panic!("invalid hex nibble"));
            bytes.push(
                u8::try_from((high << 4) | low)
                    .unwrap_or_else(|_| panic!("hex byte should fit into u8")),
            );
        }
        bytes
    }

    fn hex32(value: &str) -> [u8; 32] {
        hex_bytes(value).try_into().unwrap_or_else(|_| panic!("expected a 32-byte hex value"))
    }

    fn hex_encode(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut encoded = String::with_capacity(bytes.len() * 2);
        for &byte in bytes {
            encoded.push(HEX[usize::from(byte >> 4)] as char);
            encoded.push(HEX[usize::from(byte & 0x0f)] as char);
        }
        encoded
    }

    fn commitment(value: &str) -> NoteCommitment {
        NoteCommitment::new(BigUint::from_bytes_be(&hex32(value)))
            .unwrap_or_else(|error| panic!("commitment should validate: {error}"))
    }

    fn railgun_txid(value: &str) -> RailgunTxid {
        RailgunTxid::new(BigUint::from_bytes_be(&hex32(value)))
            .unwrap_or_else(|error| panic!("railgun txid should validate: {error}"))
    }

    fn assert_v2_txids_match_engine(case: &TxidCase) {
        let call = decode(&hex_bytes(&case.calldata))
            .unwrap_or_else(|error| panic!("{} should decode: {error}", case.name));
        let ids = call
            .v2_transaction_ids()
            .unwrap_or_else(|error| panic!("{} txid derivation should succeed: {error}", case.name))
            .unwrap_or_else(|| panic!("{} should expose v2 transaction ids", case.name));
        assert_eq!(ids.len(), case.transactions.len(), "{}", case.name);

        for (id, expected) in ids.iter().zip(&case.transactions) {
            assert_eq!(id.railgun_txid(), &railgun_txid(&expected.railgun_txid), "{}", case.name);
            assert_eq!(
                id.utxo_tree_in(),
                UtxoTreeCoordinate::in_tree(expected.utxo_tree_in),
                "{}",
                case.name
            );
        }
    }

    fn receiver_party(note: &NoteFixture) -> NoteParty {
        NoteParty::new(
            MasterPublicKey::new(BigUint::from_bytes_be(&hex32(&note.receiver_master_public_key)))
                .unwrap_or_else(|error| {
                    panic!("receiver master public key should validate: {error}")
                }),
            ViewingPublicKey::new(hex32(&note.receiver_viewing_public_key)),
        )
    }

    fn blinded_keys(note: &NoteFixture) -> (BlindedViewingPublicKey, BlindedViewingPublicKey) {
        (
            BlindedViewingPublicKey::new(hex32(&note.blinded_sender_viewing_key)),
            BlindedViewingPublicKey::new(hex32(&note.blinded_receiver_viewing_key)),
        )
    }

    #[test]
    fn selectors_match_independent_abi_evidence() {
        let fixtures = fixtures();

        assert_eq!(fixtures.selectors.v2_transact, "0xd8ae136a");
        assert_eq!(fixtures.selectors.v2_relay, "0x28223a77");
        assert_eq!(fixtures.selectors.v3_execute, "0x3474c6fe");
        assert_eq!(fixtures.selectors.relay_adapt7702_current, "0x3e12cc2e");
        assert_eq!(fixtures.selectors.relay_adapt7702_legacy, "0xc61e6b9d");

        assert_eq!(hex_encode(&abi::transactCall::SELECTOR), "d8ae136a");
        assert_eq!(hex_encode(&abi::relayCall::SELECTOR), "28223a77");
        assert_eq!(hex_encode(&abi::executeCall::SELECTOR), "3474c6fe");
        assert_eq!(hex_encode(&abi_7702::execute_0Call::SELECTOR), "3e12cc2e");
        assert_eq!(hex_encode(&abi_7702::execute_1Call::SELECTOR), "c61e6b9d");
    }

    #[test]
    fn decodes_relay_adapt_7702_current_and_legacy_fixtures() {
        let fixtures = fixtures();

        for case in [&fixtures.relay_adapt7702_current, &fixtures.relay_adapt7702_legacy] {
            let call = decode(&hex_bytes(&case.calldata))
                .unwrap_or_else(|error| panic!("7702 execute fixture should decode: {error}"));

            assert_eq!(call.kind(), CallKind::RelayAdapt7702Execute);
            assert_eq!(call.transactions().len(), 1);

            let VersionedTransaction::V2(transaction) = &call.transactions()[0] else {
                panic!("7702 execute fixture should project a v2 transaction");
            };
            assert_eq!(
                transaction.commitments(),
                &[commitment(
                    case.commitment
                        .as_deref()
                        .unwrap_or_else(|| panic!("7702 fixture should carry a commitment"))
                )]
            );
            assert_eq!(transaction.bound_params().commitment_ciphertext().len(), 1);

            let calldata = hex_bytes(&case.calldata);
            let arguments = &calldata[SELECTOR_LENGTH..];
            let (prices, limit): (Vec<u128>, U256) =
                if calldata[..SELECTOR_LENGTH] == abi_7702::execute_0Call::SELECTOR {
                    let raw = abi_7702::execute_0Call::abi_decode_raw_validate(arguments)
                        .unwrap_or_else(|error| panic!("current form should decode: {error}"));
                    (
                        raw._transactions
                            .iter()
                            .map(|t| t.boundParams.minGasPrice.to::<u128>())
                            .collect(),
                        raw._actionData.minGasLimit,
                    )
                } else {
                    let raw = abi_7702::execute_1Call::abi_decode_raw_validate(arguments)
                        .unwrap_or_else(|error| panic!("legacy form should decode: {error}"));
                    (
                        raw._transactions
                            .iter()
                            .map(|t| t.boundParams.minGasPrice.to::<u128>())
                            .collect(),
                        raw._actionData.minGasLimit,
                    )
                };
            let floors = call
                .relay_adapt_7702_floors()
                .unwrap_or_else(|| panic!("7702 execute should expose floors"));
            assert_eq!(floors.proof_min_gas_prices(), prices.as_slice());
            assert_eq!(
                floors.action_min_gas_limit(),
                &BigUint::from_bytes_be(&limit.to_be_bytes::<32>())
            );
        }
    }

    #[test]
    fn relay_adapt_7702_floors_keep_full_abi_width() {
        let fixtures = fixtures();
        let max_uint72 = (1_u128 << 72) - 1;
        let wide_limit = U256::from(u64::MAX) + U256::from(1_u8) + (U256::from(1_u8) << 200);

        let current = hex_bytes(&fixtures.relay_adapt7702_current.calldata);
        let mut call =
            abi_7702::execute_0Call::abi_decode_raw_validate(&current[SELECTOR_LENGTH..])
                .unwrap_or_else(|error| panic!("current form should decode: {error}"));
        call._transactions[0].boundParams.minGasPrice = alloy_primitives::Uint::from(max_uint72);
        call._actionData.minGasLimit = wide_limit;
        let decoded = decode(&call.abi_encode())
            .unwrap_or_else(|error| panic!("widened current form should decode: {error}"));
        let floors = decoded
            .relay_adapt_7702_floors()
            .unwrap_or_else(|| panic!("current form should expose floors"));
        assert_eq!(floors.proof_min_gas_prices(), &[max_uint72]);
        assert_eq!(
            floors.action_min_gas_limit(),
            &BigUint::from_bytes_be(&wide_limit.to_be_bytes::<32>())
        );

        let legacy = hex_bytes(&fixtures.relay_adapt7702_legacy.calldata);
        let mut call = abi_7702::execute_1Call::abi_decode_raw_validate(&legacy[SELECTOR_LENGTH..])
            .unwrap_or_else(|error| panic!("legacy form should decode: {error}"));
        let second = call._transactions[0].clone();
        call._transactions[0].boundParams.minGasPrice = alloy_primitives::Uint::from(7_u8);
        call._transactions.push(second);
        call._transactions[1].boundParams.minGasPrice = alloy_primitives::Uint::from(max_uint72);
        let decoded = decode(&call.abi_encode())
            .unwrap_or_else(|error| panic!("widened legacy form should decode: {error}"));
        let floors = decoded
            .relay_adapt_7702_floors()
            .unwrap_or_else(|| panic!("legacy form should expose floors"));
        assert_eq!(floors.proof_min_gas_prices(), &[7, max_uint72]);
    }

    #[test]
    fn non_7702_calls_expose_no_relay_adapt_7702_floors() {
        let fixtures = fixtures();
        for calldata in [
            &fixtures.v2_accepted.calldata,
            &fixtures.v2_relay_accepted.calldata,
            &fixtures.v3_accepted.calldata,
        ] {
            let call = decode(&hex_bytes(calldata))
                .unwrap_or_else(|error| panic!("fixture should decode: {error}"));
            assert!(call.relay_adapt_7702_floors().is_none());
        }
    }

    #[test]
    fn real_sepolia_relay_txids_match_engine_vectors() {
        let fixtures = railgun_txid_fixtures();
        assert_eq!(fixtures.relays.len(), 2);

        for case in &fixtures.relays {
            assert_v2_txids_match_engine(case);
        }
    }

    #[test]
    fn v2_call_shapes_expose_engine_txids_and_input_trees() {
        let fixtures = railgun_txid_fixtures();
        let names = fixtures.fixtures.iter().map(|case| case.name.as_str()).collect::<Vec<_>>();
        assert_eq!(
            names,
            [
                "v2RelayAccepted",
                "v2TwoTransactions",
                "relayAdapt7702Current",
                "relayAdapt7702Legacy",
                "v2TwoTransactionsDifferentTrees",
            ]
        );

        for case in &fixtures.fixtures {
            assert_v2_txids_match_engine(case);
        }

        let multi = fixtures
            .fixtures
            .iter()
            .find(|case| case.name == "v2TwoTransactionsDifferentTrees")
            .unwrap_or_else(|| panic!("different-tree multi-transaction fixture should exist"));
        assert_eq!(multi.transactions.len(), 2);
        assert_ne!(multi.transactions[0].utxo_tree_in, multi.transactions[1].utxo_tree_in);
    }

    #[test]
    fn v2_txid_keeps_uint72_min_gas_price_width() {
        let fixtures = railgun_txid_fixtures();
        let case = &fixtures.uint72_min_gas_price_case;
        assert_eq!(case.name, "v2AcceptedMinGasPriceAboveUint48");

        let calldata = hex_bytes(&case.calldata);
        let raw = abi::transactCall::abi_decode_raw_validate(&calldata[SELECTOR_LENGTH..])
            .unwrap_or_else(|error| panic!("uint72 fixture should decode: {error}"));
        let min_gas_price = raw._transactions[0].boundParams.minGasPrice.to::<u128>();
        assert!(min_gas_price > (1_u128 << 48) - 1);
        assert_eq!(min_gas_price, (1_u128 << 72) - 1);

        assert_v2_txids_match_engine(case);
    }

    #[test]
    fn v3_execute_exposes_no_v2_transaction_ids() {
        let fixtures = fixtures();
        let call = decode(&hex_bytes(&fixtures.v3_accepted.calldata))
            .unwrap_or_else(|error| panic!("v3 execute fixture should decode: {error}"));
        assert_eq!(call.kind(), CallKind::V3Execute);
        assert!(matches!(call.v2_transaction_ids(), Ok(None)));

        let empty = decode(&hex_bytes(&fixtures.v2_empty.calldata))
            .unwrap_or_else(|error| panic!("empty batch fixture should decode: {error}"));
        assert!(matches!(empty.v2_transaction_ids(), Ok(Some(ids)) if ids.is_empty()));
    }

    #[test]
    fn non_field_nullifier_still_decodes_and_txid_reports_error() {
        let fixtures = fixtures();
        let baseline = decode(&hex_bytes(&fixtures.v2_accepted.calldata))
            .unwrap_or_else(|error| panic!("baseline fixture should decode: {error}"));
        let mut raw = abi::transactCall::abi_decode_raw_validate(
            &hex_bytes(&fixtures.v2_accepted.calldata)[SELECTOR_LENGTH..],
        )
        .unwrap_or_else(|error| panic!("baseline fixture should decode: {error}"));
        raw._transactions[0].nullifiers = vec![FixedBytes::<32>::from([0xff_u8; 32])];

        let decoded = decode(&raw.abi_encode())
            .unwrap_or_else(|error| panic!("non-field nullifier fixture should decode: {error}"));
        assert_eq!(decoded.kind(), CallKind::V2Transact);
        assert_eq!(decoded.transactions(), baseline.transactions());
        assert_eq!(
            decoded.v2_transaction_ids(),
            Err(V2TransactionIdsError::InvalidNullifier {
                transaction_index: 0,
                nullifier_index: 0,
            })
        );
    }

    #[test]
    fn non_field_nullifier_keeps_7702_floors_available() {
        let fixtures = fixtures();
        let calldata = hex_bytes(&fixtures.relay_adapt7702_current.calldata);
        let baseline = decode(&calldata)
            .unwrap_or_else(|error| panic!("baseline 7702 fixture should decode: {error}"));
        let mut raw =
            abi_7702::execute_0Call::abi_decode_raw_validate(&calldata[SELECTOR_LENGTH..])
                .unwrap_or_else(|error| panic!("baseline 7702 fixture should decode: {error}"));
        raw._transactions[0].nullifiers = vec![FixedBytes::<32>::from([0xff_u8; 32])];

        let decoded = decode(&raw.abi_encode())
            .unwrap_or_else(|error| panic!("non-field nullifier 7702 should decode: {error}"));
        assert_eq!(decoded.kind(), CallKind::RelayAdapt7702Execute);
        assert_eq!(decoded.transactions(), baseline.transactions());
        assert_eq!(decoded.relay_adapt_7702_floors(), baseline.relay_adapt_7702_floors());
        assert_eq!(
            decoded.v2_transaction_ids(),
            Err(V2TransactionIdsError::InvalidNullifier {
                transaction_index: 0,
                nullifier_index: 0,
            })
        );
    }

    #[test]
    fn over_thirteen_commitments_still_decode_and_txid_reports_error() {
        let fixtures = fixtures();
        let mut raw = abi::transactCall::abi_decode_raw_validate(
            &hex_bytes(&fixtures.v2_accepted.calldata)[SELECTOR_LENGTH..],
        )
        .unwrap_or_else(|error| panic!("baseline fixture should decode: {error}"));
        let valid_commitment = FixedBytes::<32>::from(hex32(
            fixtures
                .v2_accepted
                .commitment
                .as_deref()
                .unwrap_or_else(|| panic!("v2 accepted fixture should carry a commitment")),
        ));
        raw._transactions[0].commitments = vec![valid_commitment; 14];

        let decoded = decode(&raw.abi_encode())
            .unwrap_or_else(|error| panic!("over-thirteen commitments should decode: {error}"));
        let VersionedTransaction::V2(transaction) = &decoded.transactions()[0] else {
            panic!("over-thirteen commitment fixture should project a v2 transaction");
        };
        assert_eq!(transaction.commitments().len(), 14);
        assert_eq!(
            decoded.v2_transaction_ids(),
            Err(V2TransactionIdsError::TxidDerivation(RailgunTxidError::TooManyCommitments))
        );
    }

    #[test]
    fn over_thirteen_nullifiers_still_decode_and_txid_reports_error() {
        let fixtures = fixtures();
        let baseline = decode(&hex_bytes(&fixtures.v2_accepted.calldata))
            .unwrap_or_else(|error| panic!("baseline fixture should decode: {error}"));
        let mut raw = abi::transactCall::abi_decode_raw_validate(
            &hex_bytes(&fixtures.v2_accepted.calldata)[SELECTOR_LENGTH..],
        )
        .unwrap_or_else(|error| panic!("baseline fixture should decode: {error}"));
        raw._transactions[0].nullifiers = vec![FixedBytes::<32>::from([1_u8; 32]); 14];

        let decoded = decode(&raw.abi_encode())
            .unwrap_or_else(|error| panic!("over-thirteen nullifiers should decode: {error}"));
        assert_eq!(decoded.transactions(), baseline.transactions());
        assert_eq!(
            decoded.v2_transaction_ids(),
            Err(V2TransactionIdsError::TxidDerivation(RailgunTxidError::TooManyNullifiers))
        );
    }

    #[test]
    fn decodes_v2_transact_fixture() {
        let fixtures = fixtures();
        let call = decode(&hex_bytes(&fixtures.v2_accepted.calldata))
            .unwrap_or_else(|error| panic!("v2 transact fixture should decode: {error}"));

        assert_eq!(call.kind(), CallKind::V2Transact);
        assert_eq!(call.transactions().len(), 1);

        let VersionedTransaction::V2(transaction) = &call.transactions()[0] else {
            panic!("v2 transact fixture should project a v2 transaction");
        };
        assert_eq!(transaction.txid_version(), TxidVersion::V2PoseidonMerkle);
        assert_eq!(transaction.commitments().len(), 1);
        assert_eq!(
            transaction.commitments()[0],
            commitment(
                &fixtures
                    .v2_accepted
                    .commitment
                    .clone()
                    .unwrap_or_else(|| panic!("v2 accepted fixture should carry a commitment"))
            )
        );
        assert_eq!(transaction.bound_params().commitment_ciphertext().len(), 1);
    }

    #[test]
    fn decodes_v2_relay_fixture_without_exposing_actions() {
        let fixtures = fixtures();
        let call = decode(&hex_bytes(&fixtures.v2_relay_accepted.calldata))
            .unwrap_or_else(|error| panic!("v2 relay fixture should decode: {error}"));

        assert_eq!(call.kind(), CallKind::V2Relay);
        assert_eq!(call.transactions().len(), 1);
        assert!(matches!(call.transactions()[0], VersionedTransaction::V2(_)));
    }

    #[test]
    fn decodes_v3_execute_fixture() {
        let fixtures = fixtures();
        let call = decode(&hex_bytes(&fixtures.v3_accepted.calldata))
            .unwrap_or_else(|error| panic!("v3 execute fixture should decode: {error}"));

        assert_eq!(call.kind(), CallKind::V3Execute);
        assert_eq!(call.transactions().len(), 1);

        let VersionedTransaction::V3(transaction) = &call.transactions()[0] else {
            panic!("v3 execute fixture should project a v3 transaction");
        };
        assert_eq!(transaction.txid_version(), TxidVersion::V3PoseidonMerkle);
        assert_eq!(transaction.commitments(), &[commitment(&fixtures.v3_accepted.commitment)]);
        assert_eq!(transaction.bound_params().local().commitment_ciphertext().len(), 1);
    }

    #[test]
    fn v2_transaction_id_reports_full_calldata_counts() {
        let fixtures = fixtures();
        let mut raw = abi::transactCall::abi_decode_raw_validate(
            &hex_bytes(&fixtures.v2_accepted.calldata)[SELECTOR_LENGTH..],
        )
        .unwrap_or_else(|error| panic!("baseline fixture should decode: {error}"));
        let valid_commitment = FixedBytes::<32>::from(hex32(
            fixtures
                .v2_accepted
                .commitment
                .as_deref()
                .unwrap_or_else(|| panic!("v2 accepted fixture should carry a commitment")),
        ));
        raw._transactions[0].nullifiers = vec![FixedBytes::<32>::from([1_u8; 32]); 2];
        raw._transactions[0].commitments = vec![valid_commitment; 4];

        let decoded = decode(&raw.abi_encode())
            .unwrap_or_else(|error| panic!("counted fixture should decode: {error}"));
        let ids = decoded
            .v2_transaction_ids()
            .unwrap_or_else(|error| panic!("counted fixture txids should derive: {error}"))
            .unwrap_or_else(|| panic!("v2 call should expose transaction ids"));
        assert_eq!(ids.len(), 1);
        assert_eq!(ids[0].nullifier_count(), 2);
        assert_eq!(ids[0].commitment_count(), 4);
    }

    #[test]
    fn preserves_empty_batch_and_batch_order() {
        let fixtures = fixtures();

        let empty = decode(&hex_bytes(&fixtures.v2_empty.calldata))
            .unwrap_or_else(|error| panic!("empty batch fixture should decode: {error}"));
        assert_eq!(empty.kind(), CallKind::V2Transact);
        assert!(empty.transactions().is_empty());

        let ordered = decode(&hex_bytes(&fixtures.v2_two_transactions.calldata))
            .unwrap_or_else(|error| panic!("two-transaction fixture should decode: {error}"));
        assert_eq!(ordered.transactions().len(), 2);
        assert_ne!(ordered.transactions()[0], ordered.transactions()[1]);

        for (transaction, expected) in
            ordered.transactions().iter().zip(&fixtures.v2_two_transactions.commitments)
        {
            let VersionedTransaction::V2(transaction) = transaction else {
                panic!("two-transaction fixture should project v2 transactions");
            };
            assert_eq!(transaction.commitments(), &[commitment(expected)]);
        }

        let first = extract_commitment_summary(&ordered.transactions()[0], 0)
            .unwrap_or_else(|error| panic!("first output should extract: {error}"));
        assert_eq!(
            first.commitment_hash(),
            &commitment(&fixtures.v2_two_transactions.commitments[0])
        );
    }

    #[test]
    fn preserves_missing_output_entries() {
        let fixtures = fixtures();
        let call = decode(&hex_bytes(&fixtures.v2_missing_output.calldata))
            .unwrap_or_else(|error| panic!("missing-output fixture should decode: {error}"));

        let VersionedTransaction::V2(transaction) = &call.transactions()[0] else {
            panic!("missing-output fixture should project a v2 transaction");
        };
        assert_eq!(transaction.commitments().len(), 1);
        assert!(transaction.bound_params().commitment_ciphertext().is_empty());

        assert_eq!(
            extract_commitment_summary(&call.transactions()[0], 0),
            Err(TransactionCommitmentError::MissingCommitmentCiphertext { index: 0 })
        );
    }

    #[test]
    fn rejects_non_field_commitment_without_panic() {
        let fixtures = fixtures();
        assert_eq!(
            decode(&hex_bytes(&fixtures.v2_invalid_commitment.calldata)),
            Err(Error::InvalidCommitment { transaction_index: 0, commitment_index: 0 })
        );
    }

    #[test]
    fn rejects_short_and_unknown_selectors() {
        assert_eq!(decode(&[]), Err(Error::ShortInput { length: 0 }));
        assert_eq!(decode(&[0x01, 0x02, 0x03]), Err(Error::ShortInput { length: 3 }));
        assert_eq!(
            decode(&[0xde, 0xad, 0xbe, 0xef, 0x00]),
            Err(Error::UnsupportedSelector { selector: [0xde, 0xad, 0xbe, 0xef] })
        );
    }

    #[test]
    fn rejects_7702_multicall_and_unknown_selectors() {
        // RAILGUN RelayAdapt7702 multicall and adjacent entrypoints must never
        // match a supported execute selector.
        for selector in [
            [0x7a, 0x0d, 0xc2, 0xa5],
            [0xac, 0x96, 0x50, 0xd8],
            [0x24, 0x85, 0x6b, 0xc3],
            [0xe9, 0xae, 0x5c, 0x53],
        ] {
            let mut input = selector.to_vec();
            input.extend_from_slice(&[0_u8; 64]);
            assert_eq!(decode(&input), Err(Error::UnsupportedSelector { selector }));
        }
    }

    #[test]
    fn rejects_truncated_trailing_and_noncanonical_payloads() {
        let fixtures = fixtures();
        let calldata = hex_bytes(&fixtures.v2_accepted.calldata);

        let mut truncated = calldata.clone();
        truncated.pop();
        assert_eq!(decode(&truncated), Err(Error::MalformedAbi));

        let mut trailing = calldata.clone();
        trailing.push(0);
        assert_eq!(decode(&trailing), Err(Error::MalformedAbi));

        let mut bad_offset = calldata.clone();
        bad_offset[SELECTOR_LENGTH..SELECTOR_LENGTH + 32].fill(0);
        bad_offset[SELECTOR_LENGTH + 30] = 0x20;
        assert_eq!(decode(&bad_offset), Err(Error::MalformedAbi));

        let mut bad_padding = calldata;
        let padding_index = bad_padding.len() - 34;
        assert_eq!(bad_padding[padding_index], 0, "expected annotation-data padding byte");
        bad_padding[padding_index] = 1;
        assert_eq!(decode(&bad_padding), Err(Error::MalformedAbi));
    }

    #[test]
    fn v2_accepted_fixture_reconstructs_received_note() {
        let fixtures = fixtures();
        let note = &fixtures.note;
        let call = decode(&hex_bytes(&fixtures.v2_accepted.calldata))
            .unwrap_or_else(|error| panic!("v2 accepted fixture should decode: {error}"));
        let summary = extract_commitment_summary(&call.transactions()[0], 0)
            .unwrap_or_else(|error| panic!("v2 commitment summary should extract: {error}"));
        assert_eq!(summary.commitment_hash(), &commitment(&note.commitment));

        let receiver_viewing_private_key =
            ViewingPrivateKey::new(hex32(&note.receiver_viewing_private_key));
        let (blinded_sender, blinded_receiver) = blinded_keys(note);
        let shared_key =
            derive_shared_symmetric_key(&receiver_viewing_private_key, &blinded_sender)
                .unwrap_or_else(|error| panic!("receiver shared key should derive: {error}"));
        assert_eq!(hex_encode(shared_key.as_bytes()), note.shared_key);

        let VersionedCommitmentCiphertext::V2(ciphertext) = summary.commitment_ciphertext() else {
            panic!("v2 accepted fixture should yield a v2 ciphertext");
        };
        let plaintext = decrypt_v2_ciphertext(ciphertext.ciphertext(), &shared_key)
            .unwrap_or_else(|error| panic!("v2 ciphertext should decrypt: {error}"));

        let reconstructed = reconstruct_v2_note(
            &plaintext,
            &receiver_party(note),
            &blinded_sender,
            &blinded_receiver,
            NotePerspective::Received,
            None,
            summary.commitment_hash(),
        )
        .unwrap_or_else(|error| panic!("received v2 note should reconstruct: {error}"));
        assert_eq!(reconstructed.note().commitment(), summary.commitment_hash());
        assert_eq!(
            reconstructed.note().receiver().master_public_key(),
            receiver_party(note).master_public_key()
        );

        let mut wrong_bytes = hex32(&note.receiver_viewing_private_key);
        wrong_bytes[0] ^= 1;
        let wrong_key =
            derive_shared_symmetric_key(&ViewingPrivateKey::new(wrong_bytes), &blinded_sender)
                .unwrap_or_else(|error| panic!("wrong shared key should still derive: {error}"));
        assert_ne!(wrong_key, shared_key);
        assert_eq!(
            decrypt_v2_ciphertext(ciphertext.ciphertext(), &wrong_key),
            Err(V2CiphertextError::AuthenticationFailed)
        );

        let mut tampered_bytes = hex32(&note.commitment);
        tampered_bytes[31] ^= 1;
        let tampered_commitment = NoteCommitment::new(BigUint::from_bytes_be(&tampered_bytes))
            .unwrap_or_else(|error| panic!("tampered commitment should remain valid: {error}"));
        assert_eq!(
            reconstruct_v2_note(
                &plaintext,
                &receiver_party(note),
                &blinded_sender,
                &blinded_receiver,
                NotePerspective::Received,
                None,
                &tampered_commitment,
            ),
            Err(NoteReconstructionError::CommitmentMismatch)
        );
    }

    #[test]
    fn v3_accepted_fixture_reconstructs_received_note() {
        let fixtures = fixtures();
        let note = &fixtures.note;
        let call = decode(&hex_bytes(&fixtures.v3_accepted.calldata))
            .unwrap_or_else(|error| panic!("v3 accepted fixture should decode: {error}"));
        assert_eq!(call.kind(), CallKind::V3Execute);
        let summary = extract_commitment_summary(&call.transactions()[0], 0)
            .unwrap_or_else(|error| panic!("v3 commitment summary should extract: {error}"));
        assert_eq!(summary.commitment_hash(), &commitment(&fixtures.v3_accepted.commitment));

        let receiver_viewing_private_key =
            ViewingPrivateKey::new(hex32(&note.receiver_viewing_private_key));
        let (blinded_sender, blinded_receiver) = blinded_keys(note);
        let shared_key =
            derive_shared_symmetric_key(&receiver_viewing_private_key, &blinded_sender)
                .unwrap_or_else(|error| panic!("receiver shared key should derive: {error}"));

        let VersionedCommitmentCiphertext::V3(ciphertext) = summary.commitment_ciphertext() else {
            panic!("v3 accepted fixture should yield a v3 ciphertext");
        };
        let plaintext = decrypt_v3_ciphertext(ciphertext.ciphertext(), &shared_key)
            .unwrap_or_else(|error| panic!("v3 ciphertext should decrypt: {error}"));

        let reconstructed = reconstruct_v3_note(
            &plaintext,
            &receiver_party(note),
            &blinded_sender,
            &blinded_receiver,
            NotePerspective::Received,
            summary.commitment_hash(),
        )
        .unwrap_or_else(|error| panic!("received v3 note should reconstruct: {error}"));
        assert_eq!(reconstructed.note().commitment(), summary.commitment_hash());

        let mut wrong_bytes = hex32(&note.receiver_viewing_private_key);
        wrong_bytes[31] ^= 1;
        let wrong_key =
            derive_shared_symmetric_key(&ViewingPrivateKey::new(wrong_bytes), &blinded_sender)
                .unwrap_or_else(|error| panic!("wrong shared key should still derive: {error}"));
        assert_eq!(
            decrypt_v3_ciphertext(ciphertext.ciphertext(), &wrong_key),
            Err(V3CiphertextError::AuthenticationFailed)
        );
    }
}
