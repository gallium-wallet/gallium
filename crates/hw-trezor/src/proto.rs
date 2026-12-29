//! The Trezor messages this driver sends and reads: a hand-written subset
//! of `common/protob/messages-*.proto` in trezor-firmware (proto2). Field
//! numbers and wire ids are Trezor's; fields we never use are left out
//! (protobuf skips unknown fields). Repeated numbers are sent unpacked, as
//! proto2 does.

#![allow(clippy::doc_markdown)]

use prost::Message;

/// Wire ids (`MessageType_*` in messages.proto, `ThpMessageType_*` in
/// messages-thp.proto).
pub mod ty {
    pub const INITIALIZE: u16 = 0;
    pub const SUCCESS: u16 = 2;
    pub const FAILURE: u16 = 3;
    pub const GET_PUBLIC_KEY: u16 = 11;
    pub const PUBLIC_KEY: u16 = 12;
    pub const LOAD_DEVICE: u16 = 13;
    pub const SIGN_TX: u16 = 15;
    pub const FEATURES: u16 = 17;
    pub const PIN_MATRIX_REQUEST: u16 = 18;
    pub const PIN_MATRIX_ACK: u16 = 19;
    pub const CANCEL: u16 = 20;
    pub const LOCK_DEVICE: u16 = 24;
    pub const TX_REQUEST: u16 = 21;
    pub const TX_ACK: u16 = 22;
    pub const BUTTON_REQUEST: u16 = 26;
    pub const BUTTON_ACK: u16 = 27;
    pub const GET_ADDRESS: u16 = 29;
    pub const ADDRESS: u16 = 30;
    pub const SIGN_MESSAGE: u16 = 38;
    pub const MESSAGE_SIGNATURE: u16 = 40;
    pub const APPLY_SETTINGS: u16 = 25;
    pub const PASSPHRASE_REQUEST: u16 = 41;
    pub const PASSPHRASE_ACK: u16 = 42;
    pub const GET_FEATURES: u16 = 55;
    pub const DEBUG_DECISION: u16 = 100;
    pub const DEBUG_GET_STATE: u16 = 101;
    pub const DEBUG_STATE: u16 = 102;
    pub const THP_CREATE_NEW_SESSION: u16 = 1000;
    pub const THP_PAIRING_REQUEST: u16 = 1008;
    pub const THP_PAIRING_REQUEST_APPROVED: u16 = 1009;
    pub const THP_SELECT_METHOD: u16 = 1010;
    pub const THP_PAIRING_PREPARATIONS_FINISHED: u16 = 1011;
    pub const THP_CREDENTIAL_REQUEST: u16 = 1016;
    pub const THP_CREDENTIAL_RESPONSE: u16 = 1017;
    pub const THP_END_REQUEST: u16 = 1018;
    pub const THP_END_RESPONSE: u16 = 1019;
    pub const THP_CODE_ENTRY_COMMITMENT: u16 = 1024;
    pub const THP_CODE_ENTRY_CHALLENGE: u16 = 1025;
    pub const THP_CODE_ENTRY_CPACE_TREZOR: u16 = 1026;
    pub const THP_CODE_ENTRY_CPACE_HOST_TAG: u16 = 1027;
    pub const THP_CODE_ENTRY_SECRET: u16 = 1028;
    pub const DEBUG_GET_PAIRING_INFO: u16 = 9011;
    pub const DEBUG_PAIRING_INFO: u16 = 9012;
}

/// `Failure.FailureType`.
pub mod failure {
    pub const DATA_ERROR: i32 = 3;
    pub const ACTION_CANCELLED: i32 = 4;
    pub const PIN_CANCELLED: i32 = 6;
    pub const PIN_INVALID: i32 = 7;
    pub const NOT_INITIALIZED: i32 = 11;
    pub const PIN_MISMATCH: i32 = 12;
    pub const BUSY: i32 = 15;
    pub const INVALID_PROTOCOL: i32 = 17;
}

/// `ButtonRequest.ButtonRequestType` values that mean "type on the device".
pub mod button {
    pub const PASSPHRASE_ENTRY: i32 = 19;
    pub const PIN_ENTRY: i32 = 20;
}

/// `Features.Capability_PassphraseEntry`: the passphrase can be typed on
/// the device.
pub const CAPABILITY_PASSPHRASE_ENTRY: i32 = 17;

/// `InputScriptType`.
pub mod input {
    pub const SPENDADDRESS: i32 = 0;
    pub const SPENDWITNESS: i32 = 3;
    pub const SPENDP2SHWITNESS: i32 = 4;
    pub const SPENDTAPROOT: i32 = 5;
}

/// `MultisigPubkeysOrder`: the keys sorted in the script (sortedmulti).
pub const LEXICOGRAPHIC: i32 = 1;

/// `OutputScriptType`.
pub mod output {
    pub const PAYTOADDRESS: i32 = 0;
    pub const PAYTOOPRETURN: i32 = 3;
    pub const PAYTOWITNESS: i32 = 4;
    pub const PAYTOP2SHWITNESS: i32 = 5;
    pub const PAYTOTAPROOT: i32 = 6;
}

/// `TxRequest.RequestType`.
pub mod request {
    pub const TXINPUT: i32 = 0;
    pub const TXOUTPUT: i32 = 1;
    pub const TXMETA: i32 = 2;
    pub const TXFINISHED: i32 = 3;
}

/// `ThpPairingMethod`.
pub const PAIRING_CODE_ENTRY: i32 = 2;

#[derive(Clone, PartialEq, Message)]
pub struct Empty {}

#[derive(Clone, PartialEq, Message)]
pub struct Initialize {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub session_id: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Features {
    #[prost(string, optional, tag = "1")]
    pub vendor: Option<String>,
    #[prost(uint32, optional, tag = "2")]
    pub major_version: Option<u32>,
    #[prost(uint32, optional, tag = "3")]
    pub minor_version: Option<u32>,
    #[prost(uint32, optional, tag = "4")]
    pub patch_version: Option<u32>,
    #[prost(bool, optional, tag = "5")]
    pub bootloader_mode: Option<bool>,
    #[prost(bool, optional, tag = "7")]
    pub pin_protection: Option<bool>,
    #[prost(bool, optional, tag = "8")]
    pub passphrase_protection: Option<bool>,
    #[prost(string, optional, tag = "10")]
    pub label: Option<String>,
    #[prost(bool, optional, tag = "12")]
    pub initialized: Option<bool>,
    #[prost(bool, optional, tag = "16")]
    pub unlocked: Option<bool>,
    #[prost(string, optional, tag = "21")]
    pub model: Option<String>,
    #[prost(int32, repeated, packed = "false", tag = "30")]
    pub capabilities: Vec<i32>,
    #[prost(bytes = "vec", optional, tag = "35")]
    pub session_id: Option<Vec<u8>>,
    #[prost(bool, optional, tag = "36")]
    pub passphrase_always_on_device: Option<bool>,
    #[prost(string, optional, tag = "44")]
    pub internal_model: Option<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Failure {
    #[prost(int32, optional, tag = "1")]
    pub code: Option<i32>,
    #[prost(string, optional, tag = "2")]
    pub message: Option<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ButtonRequest {
    #[prost(int32, optional, tag = "1")]
    pub code: Option<i32>,
    #[prost(uint32, optional, tag = "2")]
    pub pages: Option<u32>,
    #[prost(string, optional, tag = "4")]
    pub name: Option<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PinMatrixAck {
    #[prost(string, required, tag = "1")]
    pub pin: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct PassphraseAck {
    #[prost(string, optional, tag = "1")]
    pub passphrase: Option<String>,
    #[prost(bool, optional, tag = "3")]
    pub on_device: Option<bool>,
}

#[derive(Clone, PartialEq, Message)]
pub struct HdNode {
    #[prost(uint32, required, tag = "1")]
    pub depth: u32,
    #[prost(uint32, required, tag = "2")]
    pub fingerprint: u32,
    #[prost(uint32, required, tag = "3")]
    pub child_num: u32,
    #[prost(bytes = "vec", required, tag = "4")]
    pub chain_code: Vec<u8>,
    #[prost(bytes = "vec", required, tag = "6")]
    pub public_key: Vec<u8>,
}

/// `MultisigRedeemScriptType`, the compact form: every key's account
/// node and the step below them all (`change/index`).
#[derive(Clone, PartialEq, Message)]
pub struct Multisig {
    /// One per node (empty: not signed yet).
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub signatures: Vec<Vec<u8>>,
    #[prost(uint32, required, tag = "3")]
    pub m: u32,
    #[prost(message, repeated, tag = "4")]
    pub nodes: Vec<HdNode>,
    #[prost(uint32, repeated, packed = "false", tag = "5")]
    pub address_n: Vec<u32>,
    #[prost(int32, optional, tag = "6")]
    pub pubkeys_order: Option<i32>,
}

#[derive(Clone, PartialEq, Message)]
pub struct GetPublicKey {
    #[prost(uint32, repeated, packed = "false", tag = "1")]
    pub address_n: Vec<u32>,
    #[prost(bool, optional, tag = "3")]
    pub show_display: Option<bool>,
    #[prost(string, optional, tag = "4")]
    pub coin_name: Option<String>,
    #[prost(int32, optional, tag = "5")]
    pub script_type: Option<i32>,
    #[prost(bool, optional, tag = "6")]
    pub ignore_xpub_magic: Option<bool>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PublicKey {
    #[prost(message, required, tag = "1")]
    pub node: HdNode,
    #[prost(string, required, tag = "2")]
    pub xpub: String,
    #[prost(uint32, optional, tag = "3")]
    pub root_fingerprint: Option<u32>,
}

#[derive(Clone, PartialEq, Message)]
pub struct GetAddress {
    #[prost(uint32, repeated, packed = "false", tag = "1")]
    pub address_n: Vec<u32>,
    #[prost(string, optional, tag = "2")]
    pub coin_name: Option<String>,
    #[prost(bool, optional, tag = "3")]
    pub show_display: Option<bool>,
    #[prost(message, optional, tag = "4")]
    pub multisig: Option<Multisig>,
    #[prost(int32, optional, tag = "5")]
    pub script_type: Option<i32>,
    #[prost(bool, optional, tag = "7")]
    pub chunkify: Option<bool>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Address {
    #[prost(string, required, tag = "1")]
    pub address: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct SignMessage {
    #[prost(uint32, repeated, packed = "false", tag = "1")]
    pub address_n: Vec<u32>,
    #[prost(bytes = "vec", required, tag = "2")]
    pub message: Vec<u8>,
    #[prost(string, optional, tag = "3")]
    pub coin_name: Option<String>,
    #[prost(int32, optional, tag = "4")]
    pub script_type: Option<i32>,
    #[prost(bool, optional, tag = "6")]
    pub chunkify: Option<bool>,
}

#[derive(Clone, PartialEq, Message)]
pub struct MessageSignature {
    #[prost(string, required, tag = "1")]
    pub address: String,
    #[prost(bytes = "vec", required, tag = "2")]
    pub signature: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SignTx {
    #[prost(uint32, required, tag = "1")]
    pub outputs_count: u32,
    #[prost(uint32, required, tag = "2")]
    pub inputs_count: u32,
    #[prost(string, optional, tag = "3")]
    pub coin_name: Option<String>,
    #[prost(uint32, optional, tag = "4")]
    pub version: Option<u32>,
    #[prost(uint32, optional, tag = "5")]
    pub lock_time: Option<u32>,
    #[prost(bool, optional, tag = "15")]
    pub chunkify: Option<bool>,
}

#[derive(Clone, PartialEq, Message)]
pub struct TxRequest {
    #[prost(int32, optional, tag = "1")]
    pub request_type: Option<i32>,
    #[prost(message, optional, tag = "2")]
    pub details: Option<TxRequestDetails>,
    #[prost(message, optional, tag = "3")]
    pub serialized: Option<TxRequestSerialized>,
}

#[derive(Clone, PartialEq, Message)]
pub struct TxRequestDetails {
    #[prost(uint32, optional, tag = "1")]
    pub request_index: Option<u32>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub tx_hash: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct TxRequestSerialized {
    #[prost(uint32, optional, tag = "1")]
    pub signature_index: Option<u32>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub signature: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct TxInput {
    #[prost(uint32, repeated, packed = "false", tag = "1")]
    pub address_n: Vec<u32>,
    #[prost(bytes = "vec", required, tag = "2")]
    pub prev_hash: Vec<u8>,
    #[prost(uint32, required, tag = "3")]
    pub prev_index: u32,
    #[prost(uint32, optional, tag = "5")]
    pub sequence: Option<u32>,
    #[prost(int32, optional, tag = "6")]
    pub script_type: Option<i32>,
    #[prost(message, optional, tag = "7")]
    pub multisig: Option<Multisig>,
    #[prost(uint64, required, tag = "8")]
    pub amount: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct TxOutput {
    #[prost(string, optional, tag = "1")]
    pub address: Option<String>,
    #[prost(uint32, repeated, packed = "false", tag = "2")]
    pub address_n: Vec<u32>,
    #[prost(uint64, required, tag = "3")]
    pub amount: u64,
    #[prost(int32, optional, tag = "4")]
    pub script_type: Option<i32>,
    #[prost(message, optional, tag = "5")]
    pub multisig: Option<Multisig>,
    #[prost(bytes = "vec", optional, tag = "6")]
    pub op_return_data: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PrevTx {
    #[prost(uint32, required, tag = "1")]
    pub version: u32,
    #[prost(uint32, required, tag = "4")]
    pub lock_time: u32,
    #[prost(uint32, required, tag = "6")]
    pub inputs_count: u32,
    #[prost(uint32, required, tag = "7")]
    pub outputs_count: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct PrevInput {
    #[prost(bytes = "vec", required, tag = "2")]
    pub prev_hash: Vec<u8>,
    #[prost(uint32, required, tag = "3")]
    pub prev_index: u32,
    #[prost(bytes = "vec", required, tag = "4")]
    pub script_sig: Vec<u8>,
    #[prost(uint32, required, tag = "5")]
    pub sequence: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct PrevOutput {
    #[prost(uint64, required, tag = "1")]
    pub amount: u64,
    #[prost(bytes = "vec", required, tag = "2")]
    pub script_pubkey: Vec<u8>,
}

/// `TxAckInput` (wire id 22).
#[derive(Clone, PartialEq, Message)]
pub struct TxAckInput {
    #[prost(message, required, tag = "1")]
    pub tx: TxAckInputWrapper,
}
#[derive(Clone, PartialEq, Message)]
pub struct TxAckInputWrapper {
    #[prost(message, required, tag = "2")]
    pub input: TxInput,
}

/// `TxAckOutput` (wire id 22).
#[derive(Clone, PartialEq, Message)]
pub struct TxAckOutput {
    #[prost(message, required, tag = "1")]
    pub tx: TxAckOutputWrapper,
}
#[derive(Clone, PartialEq, Message)]
pub struct TxAckOutputWrapper {
    #[prost(message, required, tag = "5")]
    pub output: TxOutput,
}

/// `TxAckPrevMeta` (wire id 22).
#[derive(Clone, PartialEq, Message)]
pub struct TxAckPrevMeta {
    #[prost(message, required, tag = "1")]
    pub tx: PrevTx,
}

/// `TxAckPrevInput` (wire id 22).
#[derive(Clone, PartialEq, Message)]
pub struct TxAckPrevInput {
    #[prost(message, required, tag = "1")]
    pub tx: TxAckPrevInputWrapper,
}
#[derive(Clone, PartialEq, Message)]
pub struct TxAckPrevInputWrapper {
    #[prost(message, required, tag = "2")]
    pub input: PrevInput,
}

/// `TxAckPrevOutput` (wire id 22).
#[derive(Clone, PartialEq, Message)]
pub struct TxAckPrevOutput {
    #[prost(message, required, tag = "1")]
    pub tx: TxAckPrevOutputWrapper,
}
#[derive(Clone, PartialEq, Message)]
pub struct TxAckPrevOutputWrapper {
    #[prost(message, required, tag = "3")]
    pub output: PrevOutput,
}

// ---------------------------------------------------------------- THP

#[derive(Clone, PartialEq, Message)]
pub struct ThpDeviceProperties {
    #[prost(string, optional, tag = "1")]
    pub internal_model: Option<String>,
    #[prost(uint32, optional, tag = "3")]
    pub protocol_version_major: Option<u32>,
    #[prost(uint32, optional, tag = "4")]
    pub protocol_version_minor: Option<u32>,
    #[prost(int32, repeated, packed = "false", tag = "5")]
    pub pairing_methods: Vec<i32>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ThpHandshakeCompletionReqNoisePayload {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub host_pairing_credential: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ThpCreateNewSession {
    #[prost(string, optional, tag = "1")]
    pub passphrase: Option<String>,
    #[prost(bool, optional, tag = "2")]
    pub on_device: Option<bool>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ThpPairingRequest {
    #[prost(string, required, tag = "1")]
    pub host_name: String,
    #[prost(string, required, tag = "2")]
    pub app_name: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ThpSelectMethod {
    #[prost(int32, required, tag = "1")]
    pub selected_pairing_method: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct ThpCodeEntryCommitment {
    #[prost(bytes = "vec", required, tag = "1")]
    pub commitment: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ThpCodeEntryChallenge {
    #[prost(bytes = "vec", required, tag = "1")]
    pub challenge: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ThpCodeEntryCpaceTrezor {
    #[prost(bytes = "vec", required, tag = "1")]
    pub cpace_trezor_public_key: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ThpCodeEntryCpaceHostTag {
    #[prost(bytes = "vec", required, tag = "1")]
    pub cpace_host_public_key: Vec<u8>,
    #[prost(bytes = "vec", required, tag = "2")]
    pub tag: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ThpCodeEntrySecret {
    #[prost(bytes = "vec", required, tag = "1")]
    pub secret: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ThpCredentialRequest {
    #[prost(bytes = "vec", required, tag = "1")]
    pub host_static_public_key: Vec<u8>,
    #[prost(bool, optional, tag = "2")]
    pub autoconnect: Option<bool>,
    #[prost(bytes = "vec", optional, tag = "3")]
    pub credential: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ThpCredentialResponse {
    #[prost(bytes = "vec", required, tag = "1")]
    pub trezor_static_public_key: Vec<u8>,
    #[prost(bytes = "vec", required, tag = "2")]
    pub credential: Vec<u8>,
}

// ------------------------------------------------- emulator (debug link)

#[derive(Clone, PartialEq, Message)]
pub struct LoadDevice {
    #[prost(string, repeated, tag = "1")]
    pub mnemonics: Vec<String>,
    #[prost(string, optional, tag = "3")]
    pub pin: Option<String>,
    #[prost(bool, optional, tag = "4")]
    pub passphrase_protection: Option<bool>,
    #[prost(string, optional, tag = "6")]
    pub label: Option<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ApplySettings {
    #[prost(bool, optional, tag = "3")]
    pub use_passphrase: Option<bool>,
}

#[derive(Clone, PartialEq, Message)]
pub struct DebugLinkDecision {
    /// `DebugButton`: 0 NO, 1 YES.
    #[prost(int32, optional, tag = "1")]
    pub button: Option<i32>,
    /// `DebugSwipeDirection`: 0 UP.
    #[prost(int32, optional, tag = "2")]
    pub swipe: Option<i32>,
    #[prost(string, optional, tag = "3")]
    pub input: Option<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct DebugLinkGetState {
    #[prost(int32, optional, tag = "3")]
    pub wait_layout: Option<i32>,
}

#[derive(Clone, PartialEq, Message)]
pub struct DebugLinkState {
    /// The PIN set on the device.
    #[prost(string, optional, tag = "2")]
    pub pin: Option<String>,
    /// Trezor One: the scrambled PIN matrix, digits in grid order.
    #[prost(string, optional, tag = "3")]
    pub matrix: Option<String>,
    #[prost(string, repeated, tag = "13")]
    pub tokens: Vec<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct DebugLinkGetPairingInfo {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub channel_id: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub handshake_hash: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct DebugLinkPairingInfo {
    #[prost(uint32, optional, tag = "3")]
    pub code_entry_code: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_numbers_are_unpacked() {
        // proto2 encoding, as trezorlib sends it: tag 1 varint per number.
        let m = GetPublicKey {
            address_n: vec![0x8000_0054, 1],
            ..Default::default()
        };
        let b = m.encode_to_vec();
        assert_eq!(b, [0x08, 0xd4, 0x80, 0x80, 0x80, 0x08, 0x08, 0x01]);
    }

    #[test]
    fn device_properties_from_the_emulator() {
        // ThpDeviceProperties of the Safe 7 emulator (2.13.2).
        let b = [
            0x0a, 0x04, b'T', b'3', b'W', b'1', 0x10, 0x00, 0x18, 0x02, 0x20, 0x01, 0x28, 0x02,
            0x28, 0x01, 0x28, 0x04,
        ];
        let p = ThpDeviceProperties::decode(&b[..]).unwrap();
        assert_eq!(p.internal_model.as_deref(), Some("T3W1"));
        assert_eq!(
            (p.protocol_version_major, p.protocol_version_minor),
            (Some(2), Some(1))
        );
        assert_eq!(p.pairing_methods, [2, 1, 4]);
    }
}
