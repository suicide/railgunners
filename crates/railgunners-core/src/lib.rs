//! Shared protocol traits and errors for the RAILGUN workspace.

pub mod address;
pub mod bip39;
pub mod blinded_commitment;
pub mod blinding;
pub mod bound_params_v2;
pub mod bound_params_v3;
pub mod ciphertext_v2;
pub mod ciphertext_v3;
pub mod commitment_ciphertext;
mod crypto;
pub mod event;
pub mod field;
pub mod hd;
pub mod keys;
pub mod merkle;
pub mod network_id;
pub mod note;
/// Canonical UTXO and txid position helpers.
pub mod position;
pub mod railgun_txid;
pub mod receipt;
pub mod shareable_viewing_key;
pub mod shared_key;
pub mod shield_ciphertext;
pub mod token;
pub mod transaction_call;
pub mod transaction_commitment;

use railgunners_types::{Address, ChainId, TxHash};

pub use address::{
    AddressDecodingError, AddressEncodingError, decode_railgun_address, encode_railgun_address,
    encode_railgun_address_prefix, encode_railgun_address_prefix_data,
};
pub use bip39::{Bip39Error, Bip39Mnemonic, Bip39WordCount};
pub use blinding::{BlindingError, derive_note_blinding_keys, unblind_note_key};
pub use bound_params_v2::{
    V2BoundParamsError, decode_v2_bound_params, derive_v2_bound_params_hash, encode_v2_bound_params,
};
pub use bound_params_v3::{
    V3BoundParamsError, decode_v3_bound_params, derive_v3_bound_params_hash, encode_v3_bound_params,
};
pub use ciphertext_v2::{
    V2CiphertextError, decode_v2_plaintext, decrypt_v2_ciphertext, encode_v2_plaintext,
    encrypt_v2_ciphertext,
};
pub use ciphertext_v3::{
    V3CiphertextError, decode_v3_plaintext, decrypt_v3_ciphertext, encode_v3_plaintext,
    encrypt_v3_ciphertext,
};
pub use commitment_ciphertext::{
    CommitmentCiphertextError, parse_commitment_ciphertext_v2, parse_commitment_ciphertext_v3,
};
pub use event::{
    DecodedCommitmentEventInput, DecodedNullifierEventInput, DecodedRailgunLogEvent,
    DecodedShieldCiphertextInput, DecodedShieldPreimageInput, DecodedTokenDataInput,
    DecodedUnshieldEventInput, DecodedV2CommitmentCiphertextInput,
    DecodedV3CommitmentCiphertextInput, EventError, RawRailgunLog, RawRailgunLogError,
    RawRailgunLogVersion, V2NullifierEventInput, V2ShieldEventInput, V2TransactEventInput,
    V2UnshieldEventInput, V3NullifierEventInput, V3ShieldEventInput, V3TransactEventInput,
    V3TransactionEventInput, V3TransactionUnshieldDataInput, V3UnshieldEventInput,
    decode_commitment_event, decode_nullifier_event, decode_raw_railgun_log, decode_unshield_event,
    decode_v2_nullifier_event, decode_v2_shield_event, decode_v2_transact_event,
    decode_v2_unshield_event, decode_v3_nullifier_event, decode_v3_shield_event,
    decode_v3_transact_event, decode_v3_transaction_event, decode_v3_unshield_event,
};
pub use field::parse_canonical_field_bytes;
pub use hd::{
    DerivationPath, HardenedIndex, KeyDerivationError, WalletNode, derive_master_node, derive_node,
    derive_node_from_str, derive_spending_and_viewing_nodes, derive_spending_node,
    derive_viewing_node, spending_path, viewing_path,
};
pub use keys::{
    SearchCandidateKeys, build_wallet_scan_key_bundle, derive_master_public_key,
    derive_nullifying_key, derive_nullifying_key_from_bytes, derive_search_keys_from_seed,
    derive_spending_key_pair, derive_spending_public_key, derive_spending_public_key_from_bytes,
    derive_viewing_key_pair, derive_viewing_public_key, derive_viewing_public_key_from_bytes,
    spending_private_key_from_node, viewing_private_key_from_node,
};
pub use merkle::{
    MerkleProofError, create_dummy_merkle_proof, railgun_merkle_zero, verify_merkle_proof,
};
pub use network_id::{NetworkIdError, decode_network_id, encode_network_id};
pub use note::{
    NoteReconstructionError, compute_tracked_note_nullifier, decode_master_public_key,
    derive_note_commitment, derive_note_public_key, derive_nullifier, encode_master_public_key,
    is_received_by_wallet, is_sent_by_wallet, matches_emitted_nullifier, reconstruct_v2_note,
    reconstruct_v3_note, recover_sender, sender_visibility, spent_state_for_tracked_note,
    validate_note_commitment, wallet_note_ownership,
};
pub use position::{
    PositionError, commitment_leaf_position, global_tree_position,
    global_tree_position_pre_transaction_poi_proof,
    pre_transaction_poi_proof_hardcoded_leaf_position, pre_transaction_poi_proof_hardcoded_tree,
    unshield_event_hardcoded_leaf_position, unshield_event_hardcoded_tree,
};
pub use railgun_txid::{
    RailgunTxidError, derive_commitments_hash, derive_nullifiers_hash, derive_railgun_txid,
    derive_railgun_txid_leaf_hash, derive_verification_hash,
};
pub use receipt::{ReceiptInspectionError, ReceiptPublicOutcome, inspect_public_railgun_receipt};
pub use shareable_viewing_key::{
    ShareableViewingKeyError, decode_shareable_viewing_key, encode_shareable_viewing_key,
    pack_spending_public_key, unpack_spending_public_key,
};
pub use shared_key::{
    SharedKeyError, derive_shared_symmetric_key, derive_shared_symmetric_key_from_bytes,
};
pub use shield_ciphertext::{
    ShieldCiphertextError, decrypt_shield_random, parse_shield_ciphertext,
};
pub use token::{CanonicalTokenData, derive_token_hash, encode_token_data};
pub use transaction_commitment::{TransactionCommitmentError, extract_commitment_summary};

/// Result alias used across foundational crates.
pub type Result<T, E = RailgunError> = core::result::Result<T, E>;

/// Common SDK error scaffold used by early crates.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RailgunError {
    /// Invalid external input reached the domain boundary.
    InvalidInput(&'static str),
    /// A feature is intentionally not implemented in the current environment.
    Unsupported(&'static str),
    /// An external system failed without a richer typed error.
    External(&'static str),
}

impl core::fmt::Display for RailgunError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidInput(message) | Self::Unsupported(message) | Self::External(message) => {
                formatter.write_str(message)
            }
        }
    }
}

impl std::error::Error for RailgunError {}

/// Shared crate metadata exposed across surfaces.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SdkInfo {
    /// Workspace crate name.
    pub name: &'static str,
    /// Workspace crate version.
    pub version: &'static str,
}

/// Capability for reading chain information and submitting transactions.
pub trait ChainProvider {
    /// Provider-specific error type.
    type Error;

    /// Returns the active chain identifier.
    ///
    /// # Errors
    ///
    /// Returns any error produced by the underlying provider.
    fn chain_id(&self) -> core::result::Result<ChainId, Self::Error>;

    /// Sends a serialized transaction payload.
    ///
    /// # Errors
    ///
    /// Returns any error produced while submitting the transaction.
    fn send_transaction(&self, payload: &[u8]) -> core::result::Result<TxHash, Self::Error>;
}

/// Capability for signing wallet-controlled messages.
pub trait Signer {
    /// Signer-specific error type.
    type Error;

    /// Returns the controlling address for the signer.
    fn address(&self) -> Address;

    /// Signs an arbitrary message.
    ///
    /// # Errors
    ///
    /// Returns any error produced by the signer implementation.
    fn sign_message(&self, message: &[u8]) -> core::result::Result<Vec<u8>, Self::Error>;
}

/// Capability for storing and loading opaque wallet state.
pub trait WalletStore {
    /// Store-specific error type.
    type Error;

    /// Persists bytes under a namespaced key.
    ///
    /// # Errors
    ///
    /// Returns any error produced while writing to the store.
    fn put(&mut self, key: &str, value: &[u8]) -> core::result::Result<(), Self::Error>;

    /// Loads bytes previously stored for a key.
    ///
    /// # Errors
    ///
    /// Returns any error produced while reading from the store.
    fn get(&self, key: &str) -> core::result::Result<Option<Vec<u8>>, Self::Error>;
}

/// Returns a shared workspace identity value.
#[must_use]
pub const fn sdk_info() -> SdkInfo {
    SdkInfo { name: "railguncli", version: env!("CARGO_PKG_VERSION") }
}
