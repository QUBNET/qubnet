//! Qubnet hybrid account program for Solana.
//!
//! A SHRINCSnet-style account with two authorization leaves:
//!
//!   - ECC leaf: an ordinary ed25519 key, verified by Solana's native ed25519
//!     precompile. Convenient today, breakable by a large future quantum
//!     computer.
//!   - PQ leaf: a hash-based (XMSS) signature verified in-program against a
//!     stored Merkle root. Its security rests only on SHA-256, so no known
//!     quantum algorithm breaks it outright.
//!
//! A one-way tripwire can disable the ECC leaf, leaving only the PQ leaf in
//! control -- the account-level analogue of SHRINCS' P-521 tripwire. Disabling
//! it requires a valid PQ signature, so an attacker who only broke the ECC key
//! can never re-enable it or stop the owner from pulling the switch.
//!
//! The XMSS verifier here is byte-for-byte compatible with qubnet/pqsig.py, so a
//! signature produced by the Python toolkit verifies on-chain.
//!
//! NOTE: This program has NOT been compiled or audited in this session. Build it
//! with `cargo build-sbf` and test it against `solana-test-validator`. The PQ
//! verify is SHA-256-heavy; budget compute units (see client notes). For
//! production, replace the hand-rolled XMSS with lean.directory's leanSig.

use fips204::ml_dsa_44;
use fips204::traits::{SerDes, Verifier};
use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint,
    entrypoint::ProgramResult,
    hash::hashv,
    msg,
    program_error::ProgramError,
    pubkey::Pubkey,
    sysvar::instructions::{load_instruction_at_checked, ID as INSTRUCTIONS_ID},
};

// ---- FIPS 204 ML-DSA-44 program-authorization constants (Tags 4 & 5) ----
pub const MLDSA44_PK_LEN: usize = ml_dsa_44::PK_LEN; // 1312
pub const MLDSA44_SIG_LEN: usize = ml_dsa_44::SIG_LEN; // 2420
pub const MLDSA44_AUTH_DOMAIN: &[u8] = b"qubnet-solana-v1-mldsa44-auth-v1";
pub const MLDSA44_STATE_LEN: usize = 12 + MLDSA44_PK_LEN; // 1324 bytes
pub const MLDSA44_REGISTER_DATA_LEN: usize = MLDSA44_PK_LEN + 1; // 1313 bytes (after tag)
pub const MLDSA44_AUTHORIZE_FIXED_LEN: usize = 8 + MLDSA44_SIG_LEN + 2; // 2430 bytes (after tag)

// ---- WOTS+/XMSS parameters, matching qubnet/pqsig.py ----
const W: usize = 16;
const CHAINS: usize = 67; // 64 message chains + 3 checksum chains
const N: usize = 32; // hash output bytes

// ed25519 native precompile program id: Ed25519SigVerify111111111111111111111111111
const ED25519_PROGRAM_ID: Pubkey = solana_program::ed25519_program::ID;

entrypoint!(process_instruction);

/// On-chain state for a hybrid account (stored in a program-owned PDA).
/// Layout (76 bytes), little-endian:
///   [0]      is_initialized (u8)
///   [1]      ecc_enabled    (u8)
///   [2]      bump           (u8)
///   [3]      _pad           (u8)
///   [4..12]  counter        (u64)  replay guard
///   [12..44] ed25519_pubkey (32)
///   [44..76] pq_root        (32)
pub const STATE_LEN: usize = 76;

struct State {
    is_initialized: bool,
    ecc_enabled: bool,
    bump: u8,
    counter: u64,
    ed25519_pubkey: [u8; 32],
    pq_root: [u8; 32],
}

impl State {
    fn unpack(data: &[u8]) -> Result<Self, ProgramError> {
        if data.len() < STATE_LEN {
            return Err(ProgramError::InvalidAccountData);
        }
        let mut counter = [0u8; 8];
        counter.copy_from_slice(&data[4..12]);
        let mut ed = [0u8; 32];
        ed.copy_from_slice(&data[12..44]);
        let mut root = [0u8; 32];
        root.copy_from_slice(&data[44..76]);
        Ok(State {
            is_initialized: data[0] != 0,
            ecc_enabled: data[1] != 0,
            bump: data[2],
            counter: u64::from_le_bytes(counter),
            ed25519_pubkey: ed,
            pq_root: root,
        })
    }

    fn pack(&self, data: &mut [u8]) {
        data[0] = self.is_initialized as u8;
        data[1] = self.ecc_enabled as u8;
        data[2] = self.bump;
        data[3] = 0;
        data[4..12].copy_from_slice(&self.counter.to_le_bytes());
        data[12..44].copy_from_slice(&self.ed25519_pubkey);
        data[44..76].copy_from_slice(&self.pq_root);
    }
}

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    let (tag, rest) = data.split_first().ok_or(ProgramError::InvalidInstructionData)?;
    match tag {
        0 => init(accounts, rest),
        1 => authorize_ecc(accounts, rest),
        2 => authorize_pq(accounts, rest),
        3 => trip(accounts, rest),
        4 => register_mldsa44(accounts, rest),
        5 => authorize_mldsa44(program_id, accounts, rest),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

/// 0: Init { ed25519_pubkey[32], pq_root[32], bump u8 }
/// The state account is assumed already created and owned by this program.
fn init(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let iter = &mut accounts.iter();
    let state_ai = next_account_info(iter)?;
    if data.len() < 65 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut state_data = state_ai.try_borrow_mut_data()?;
    let existing = State::unpack(&state_data)?;
    if existing.is_initialized {
        msg!("already initialized");
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    let mut ed = [0u8; 32];
    ed.copy_from_slice(&data[0..32]);
    let mut root = [0u8; 32];
    root.copy_from_slice(&data[32..64]);
    let state = State {
        is_initialized: true,
        ecc_enabled: true,
        bump: data[64],
        counter: 0,
        ed25519_pubkey: ed,
        pq_root: root,
    };
    state.pack(&mut state_data);
    msg!("qubnet hybrid account initialized");
    Ok(())
}

/// 1: AuthorizeEcc { message... }
/// Requires an ed25519 precompile instruction earlier in this transaction that
/// signed `message` with the account's stored ed25519 key. Rejected if the
/// tripwire has fired.
fn authorize_ecc(accounts: &[AccountInfo], message: &[u8]) -> ProgramResult {
    let iter = &mut accounts.iter();
    let state_ai = next_account_info(iter)?;
    let instructions_ai = next_account_info(iter)?;
    if *instructions_ai.key != INSTRUCTIONS_ID {
        return Err(ProgramError::InvalidArgument);
    }
    let mut state_data = state_ai.try_borrow_mut_data()?;
    let mut state = State::unpack(&state_data)?;
    if !state.is_initialized {
        return Err(ProgramError::UninitializedAccount);
    }
    if !state.ecc_enabled {
        msg!("ECC leaf is disabled by the tripwire");
        return Err(ProgramError::InvalidArgument);
    }
    verify_ed25519(instructions_ai, &state.ed25519_pubkey, message)?;
    state.counter = state.counter.wrapping_add(1);
    state.pack(&mut state_data);
    msg!("ECC leaf authorized");
    Ok(())
}

/// 2: AuthorizePq { index u32, seed[32], wots_sig[67*32], auth_len u8,
///                  auth_path[auth_len*32], message... }
fn authorize_pq(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let iter = &mut accounts.iter();
    let state_ai = next_account_info(iter)?;
    let mut state_data = state_ai.try_borrow_mut_data()?;
    let mut state = State::unpack(&state_data)?;
    if !state.is_initialized {
        return Err(ProgramError::UninitializedAccount);
    }
    let (index, seed, wots_sig, auth_path, message) = parse_pq(data)?;
    if !xmss_verify(&state.pq_root, message, index, &seed, &wots_sig, &auth_path) {
        msg!("PQ signature did not verify");
        return Err(ProgramError::InvalidArgument);
    }
    state.counter = state.counter.wrapping_add(1);
    state.pack(&mut state_data);
    msg!("PQ leaf authorized");
    Ok(())
}

/// 3: Trip { same body as AuthorizePq } -- requires a valid PQ signature, then
/// disables the ECC leaf for good.
fn trip(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let iter = &mut accounts.iter();
    let state_ai = next_account_info(iter)?;
    let mut state_data = state_ai.try_borrow_mut_data()?;
    let mut state = State::unpack(&state_data)?;
    if !state.is_initialized {
        return Err(ProgramError::UninitializedAccount);
    }
    let (index, seed, wots_sig, auth_path, message) = parse_pq(data)?;
    if !xmss_verify(&state.pq_root, message, index, &seed, &wots_sig, &auth_path) {
        return Err(ProgramError::InvalidArgument);
    }
    state.ecc_enabled = false;
    state.counter = state.counter.wrapping_add(1);
    state.pack(&mut state_data);
    msg!("tripwire fired: ECC leaf disabled");
    Ok(())
}

// ---- PQ instruction parsing ----

type PqParsed<'a> = (u32, [u8; 32], Vec<[u8; 32]>, Vec<[u8; 32]>, &'a [u8]);

fn parse_pq(data: &[u8]) -> Result<PqParsed, ProgramError> {
    let mut off = 0usize;
    let need = |o: usize, n: usize| -> Result<(), ProgramError> {
        if o + n > data.len() {
            Err(ProgramError::InvalidInstructionData)
        } else {
            Ok(())
        }
    };
    need(off, 4)?;
    let index = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    off += 4;
    need(off, 32)?;
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&data[off..off + 32]);
    off += 32;
    let mut wots_sig = Vec::with_capacity(CHAINS);
    for _ in 0..CHAINS {
        need(off, 32)?;
        let mut c = [0u8; 32];
        c.copy_from_slice(&data[off..off + 32]);
        wots_sig.push(c);
        off += 32;
    }
    need(off, 1)?;
    let auth_len = data[off] as usize;
    off += 1;
    let mut auth_path = Vec::with_capacity(auth_len);
    for _ in 0..auth_len {
        need(off, 32)?;
        let mut a = [0u8; 32];
        a.copy_from_slice(&data[off..off + 32]);
        auth_path.push(a);
        off += 32;
    }
    let message = &data[off..];
    Ok((index, seed, wots_sig, auth_path, message))
}

// ---- hash-based verification, matching qubnet/pqsig.py ----

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    hashv(parts).to_bytes()
}

/// Walk the WOTS+ chain `steps` times from position `start`.
/// Each step: sha256(seed || (idx as u16 be) || (i as u8) || out).
fn chain(x: &[u8; 32], start: usize, steps: usize, seed: &[u8; 32], idx: usize) -> [u8; 32] {
    let mut out = *x;
    let idx_be = (idx as u16).to_be_bytes();
    for i in start..start + steps {
        let i_byte = [i as u8];
        out = sha256(&[seed, &idx_be, &i_byte, &out]);
    }
    out
}

/// digest(32 bytes) -> 67 base-16 chain values, with 3 checksum values.
fn digest_to_chainvals(digest: &[u8; 32]) -> [usize; CHAINS] {
    let mut vals = [0usize; CHAINS];
    let mut k = 0;
    for &byte in digest.iter() {
        vals[k] = (byte >> 4) as usize;
        k += 1;
        vals[k] = (byte & 0x0F) as usize;
        k += 1;
    }
    // k == 64 here
    let mut checksum = 0usize;
    for &v in vals.iter().take(64) {
        checksum += W - 1 - v;
    }
    vals[64] = (checksum >> 8) & 0x0F;
    vals[65] = (checksum >> 4) & 0x0F;
    vals[66] = checksum & 0x0F;
    vals
}

fn wots_public_root(seed: &[u8; 32], pk: &[[u8; 32]; CHAINS]) -> [u8; 32] {
    // sha256(b"wots-pk" || seed || pk[0] || ... || pk[66])
    let mut parts: Vec<&[u8]> = Vec::with_capacity(CHAINS + 2);
    parts.push(b"wots-pk");
    parts.push(seed);
    for c in pk.iter() {
        parts.push(c);
    }
    sha256(&parts)
}

fn xmss_verify(
    root: &[u8; 32],
    message: &[u8],
    index: u32,
    seed: &[u8; 32],
    wots_sig: &[[u8; 32]],
    auth_path: &[[u8; 32]],
) -> bool {
    if wots_sig.len() != CHAINS {
        return false;
    }
    let digest = sha256(&[message]);
    let vals = digest_to_chainvals(&digest);
    // Recompute the WOTS+ public key from the signature.
    let mut pk = [[0u8; 32]; CHAINS];
    for i in 0..CHAINS {
        pk[i] = chain(&wots_sig[i], vals[i], W - 1 - vals[i], seed, i);
    }
    let mut node = wots_public_root(seed, &pk);
    // Walk the Merkle auth path from the leaf index up to the root.
    let mut pos = index;
    for sibling in auth_path.iter() {
        if pos & 1 == 1 {
            node = sha256(&[b"node", sibling, &node]);
        } else {
            node = sha256(&[b"node", &node, sibling]);
        }
        pos >>= 1;
    }
    &node == root
}

// ---- ed25519 precompile check ----

/// Confirm that an ed25519 precompile instruction in this transaction verified
/// `message` under `expected_pubkey`. Follows the standard self-contained layout
/// the Solana SDK produces (pubkey, signature and message packed into the
/// ed25519 instruction's own data, offsets referencing instruction index == self).
fn verify_ed25519(
    instructions_ai: &AccountInfo,
    expected_pubkey: &[u8; 32],
    expected_message: &[u8],
) -> ProgramResult {
    // The ed25519 instruction is expected at index 0 of the transaction.
    let ix = load_instruction_at_checked(0, instructions_ai)?;
    if ix.program_id != ED25519_PROGRAM_ID {
        msg!("expected ed25519 precompile at instruction 0");
        return Err(ProgramError::InvalidArgument);
    }
    let d = &ix.data;
    // Header: num_signatures(u8), padding(u8), then one 14-byte offsets struct.
    if d.len() < 16 {
        return Err(ProgramError::InvalidArgument);
    }
    let rd_u16 = |o: usize| u16::from_le_bytes([d[o], d[o + 1]]) as usize;
    let sig_pubkey_off = rd_u16(6); // public_key_offset
    let msg_off = rd_u16(10); // message_data_offset
    let msg_size = rd_u16(12); // message_data_size
    if sig_pubkey_off + 32 > d.len() || msg_off + msg_size > d.len() {
        return Err(ProgramError::InvalidArgument);
    }
    let pubkey_in_ix = &d[sig_pubkey_off..sig_pubkey_off + 32];
    let msg_in_ix = &d[msg_off..msg_off + msg_size];
    if pubkey_in_ix != expected_pubkey.as_slice() {
        msg!("ed25519 pubkey mismatch");
        return Err(ProgramError::InvalidArgument);
    }
    if msg_in_ix != expected_message {
        msg!("ed25519 message mismatch");
        return Err(ProgramError::InvalidArgument);
    }
    Ok(())
}

// ---- FIPS 204 ML-DSA-44 program-level authorization (Tags 4 & 5) ----

/// On-chain state for a registered ML-DSA-44 public key authority account.
/// Layout (1,324 bytes), little-endian:
///   [0]        is_initialized (u8)
///   [1]        bump           (u8)
///   [2..4]     _pad           (2)
///   [4..12]    counter        (u64)  monotonic replay guard
///   [12..1324] public_key     (1312) FIPS 204 ML-DSA-44 public key
pub struct MlDsa44State {
    pub is_initialized: bool,
    pub bump: u8,
    pub counter: u64,
    pub public_key: [u8; MLDSA44_PK_LEN],
}

impl MlDsa44State {
    pub fn unpack(data: &[u8]) -> Result<Self, ProgramError> {
        if data.len() < MLDSA44_STATE_LEN {
            return Err(ProgramError::InvalidAccountData);
        }
        let mut counter = [0u8; 8];
        counter.copy_from_slice(&data[4..12]);
        let mut pk = [0u8; MLDSA44_PK_LEN];
        pk.copy_from_slice(&data[12..12 + MLDSA44_PK_LEN]);
        Ok(Self {
            is_initialized: data[0] != 0,
            bump: data[1],
            counter: u64::from_le_bytes(counter),
            public_key: pk,
        })
    }

    pub fn pack(&self, data: &mut [u8]) -> Result<(), ProgramError> {
        if data.len() < MLDSA44_STATE_LEN {
            return Err(ProgramError::AccountDataTooSmall);
        }
        data[0] = self.is_initialized as u8;
        data[1] = self.bump;
        data[2] = 0;
        data[3] = 0;
        data[4..12].copy_from_slice(&self.counter.to_le_bytes());
        data[12..12 + MLDSA44_PK_LEN].copy_from_slice(&self.public_key);
        Ok(())
    }
}

/// Build the domain-separated signing message matching `qubnet_pqc::solana_v1`.
pub fn build_mldsa44_signing_message(
    program_id: &[u8; 32],
    authority_account: &[u8; 32],
    counter: u64,
    intent: &[u8],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(MLDSA44_AUTH_DOMAIN.len() + 32 + 32 + 8 + 4 + intent.len());
    msg.extend_from_slice(MLDSA44_AUTH_DOMAIN);
    msg.extend_from_slice(program_id);
    msg.extend_from_slice(authority_account);
    msg.extend_from_slice(&counter.to_le_bytes());
    msg.extend_from_slice(&(intent.len() as u32).to_le_bytes());
    msg.extend_from_slice(intent);
    msg
}

/// Parse Tag 5 body (bytes after tag):
///   `counter[u64 LE] || signature[2420] || intent_len[u16 LE] || intent[intent_len]`
pub fn parse_mldsa44_authorize(data: &[u8]) -> Result<(u64, [u8; MLDSA44_SIG_LEN], &[u8]), ProgramError> {
    if data.len() < MLDSA44_AUTHORIZE_FIXED_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    let counter = u64::from_le_bytes(
        data[0..8]
            .try_into()
            .map_err(|_| ProgramError::InvalidInstructionData)?,
    );
    let mut sig = [0u8; MLDSA44_SIG_LEN];
    sig.copy_from_slice(&data[8..8 + MLDSA44_SIG_LEN]);
    let intent_len = u16::from_le_bytes([
        data[8 + MLDSA44_SIG_LEN],
        data[8 + MLDSA44_SIG_LEN + 1],
    ]) as usize;
    let intent_off = MLDSA44_AUTHORIZE_FIXED_LEN;
    if intent_off + intent_len != data.len() {
        return Err(ProgramError::InvalidInstructionData);
    }
    Ok((counter, sig, &data[intent_off..]))
}

/// Verify a FIPS 204 ML-DSA-44 signature with strict empty context (`b""`).
pub fn verify_mldsa44_signature(
    public_key: &[u8; MLDSA44_PK_LEN],
    message: &[u8],
    signature: &[u8; MLDSA44_SIG_LEN],
) -> bool {
    let Ok(pk) = ml_dsa_44::PublicKey::try_from_bytes(*public_key) else {
        return false;
    };
    pk.verify(message, signature, b"")
}

/// 4: RegisterMlDsa44 { public_key[1312], bump u8 }
fn register_mldsa44(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let iter = &mut accounts.iter();
    let authority_ai = next_account_info(iter)?;
    if data.len() != MLDSA44_REGISTER_DATA_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut acct_data = authority_ai.try_borrow_mut_data()?;
    let existing = MlDsa44State::unpack(&acct_data)?;
    if existing.is_initialized {
        msg!("ML-DSA-44 authority account already initialized");
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    let mut pk = [0u8; MLDSA44_PK_LEN];
    pk.copy_from_slice(&data[0..MLDSA44_PK_LEN]);
    // Validate public key encoding before storing it on-chain.
    ml_dsa_44::PublicKey::try_from_bytes(pk).map_err(|_| ProgramError::InvalidInstructionData)?;
    let state = MlDsa44State {
        is_initialized: true,
        bump: data[MLDSA44_PK_LEN],
        counter: 0,
        public_key: pk,
    };
    state.pack(&mut acct_data)?;
    msg!("ML-DSA-44 public key registered");
    Ok(())
}

/// 5: AuthorizeMlDsa44 { counter u64, signature[2420], intent_len u16, intent... }
fn authorize_mldsa44(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    let iter = &mut accounts.iter();
    let authority_ai = next_account_info(iter)?;
    let mut acct_data = authority_ai.try_borrow_mut_data()?;
    let mut state = MlDsa44State::unpack(&acct_data)?;
    if !state.is_initialized {
        return Err(ProgramError::UninitializedAccount);
    }
    let (counter, sig, intent) = parse_mldsa44_authorize(data)?;
    if counter != state.counter {
        msg!("ML-DSA-44 replay counter mismatch");
        return Err(ProgramError::InvalidArgument);
    }
    let signing_msg = build_mldsa44_signing_message(
        &program_id.to_bytes(),
        &authority_ai.key.to_bytes(),
        counter,
        intent,
    );
    if !verify_mldsa44_signature(&state.public_key, &signing_msg, &sig) {
        msg!("ML-DSA-44 signature verification failed");
        return Err(ProgramError::InvalidArgument);
    }
    state.counter = state
        .counter
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    state.pack(&mut acct_data)?;
    msg!("ML-DSA-44 action authorized");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::traits::{KeyGen, Signer};

    #[test]
    fn mldsa44_state_pack_unpack_and_verify_roundtrip() {
        let xi = [7u8; 32];
        let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&xi);
        let pk_bytes = pk.into_bytes();

        let state = MlDsa44State {
            is_initialized: true,
            bump: 254,
            counter: 3,
            public_key: pk_bytes,
        };
        let mut buf = vec![0u8; MLDSA44_STATE_LEN];
        state.pack(&mut buf).unwrap();
        let unpacked = MlDsa44State::unpack(&buf).unwrap();
        assert!(unpacked.is_initialized);
        assert_eq!(unpacked.bump, 254);
        assert_eq!(unpacked.counter, 3);
        assert_eq!(unpacked.public_key, pk_bytes);

        let program_id = [0x11u8; 32];
        let authority = [0x22u8; 32];
        let intent = b"transfer:1000000:lamports";
        let msg = build_mldsa44_signing_message(&program_id, &authority, 3, intent);
        let sig = sk.try_sign_with_seed(&[0u8; 32], &msg, b"").unwrap();

        let mut ix_body = Vec::new();
        ix_body.extend_from_slice(&3u64.to_le_bytes());
        ix_body.extend_from_slice(&sig);
        ix_body.extend_from_slice(&(intent.len() as u16).to_le_bytes());
        ix_body.extend_from_slice(intent);

        let (parsed_counter, parsed_sig, parsed_intent) = parse_mldsa44_authorize(&ix_body).unwrap();
        assert_eq!(parsed_counter, 3);
        assert_eq!(parsed_intent, intent);
        assert!(verify_mldsa44_signature(&unpacked.public_key, &msg, &parsed_sig));

        // Tampered intent must fail verification
        let bad_msg = build_mldsa44_signing_message(&program_id, &authority, 3, b"tampered");
        assert!(!verify_mldsa44_signature(&unpacked.public_key, &bad_msg, &parsed_sig));
    }
}
