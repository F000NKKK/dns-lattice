use super::Nsec3Hasher;

/// SHA-1 for NSEC3 algorithm 1, implemented by ring. This is used only for
/// NSEC3 name hashing; it is not a DNSSEC signature algorithm.
#[derive(Debug, Default, Clone, Copy)]
pub struct RingSha1;

impl Nsec3Hasher for RingSha1 {
    fn algorithm(&self) -> u8 {
        1
    }

    fn digest(&self, input: &[u8], salt: &[u8]) -> Vec<u8> {
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
        ctx.update(input);
        ctx.update(salt);
        ctx.finish().as_ref().to_vec()
    }
}
