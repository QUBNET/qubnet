//! Standalone Ed25519 curve-membership check for PDA derivation.

use curve25519_dalek::edwards::CompressedEdwardsY;

/// Returns `true` if `bytes` decompresses to a valid Ed25519 curve point.
///
/// Matches Solana's `Pubkey::is_on_curve` used in `create_program_address` and
/// `find_program_address`.
pub fn is_on_curve(bytes: &[u8; 32]) -> bool {
    CompressedEdwardsY(*bytes).decompress().is_some()
}
