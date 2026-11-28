//! A sha256 [`Digest`] for forensic-rs, which defines the hashing contract but takes no hashing
//! dependency of its own (`forensic_rs::traits::digest`).

use std::io::{self, Read};

use forensic_rs::traits::digest::{ContentAddress, Digest, DigestAlgorithm};
use sha2::Digest as _;

/// Incremental sha256.
#[derive(Default)]
pub struct Sha256(sha2::Sha256);

impl Sha256 {
    pub fn new() -> Self {
        Self::default()
    }

    /// The sha256 of everything `reader` yields, read in bounded chunks.
    pub fn of_reader(reader: &mut impl Read) -> io::Result<ContentAddress> {
        let mut digest = Box::new(Self::new());
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            digest.update(&buf[..n]);
        }
        Ok(digest.finish())
    }
}

impl Digest for Sha256 {
    fn algorithm(&self) -> DigestAlgorithm {
        DigestAlgorithm::Sha256
    }

    fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    fn finish(self: Box<Self>) -> ContentAddress {
        ContentAddress::new(DigestAlgorithm::Sha256, self.0.finalize().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_published_test_vector() {
        // FIPS 180-2, appendix B.1.
        let address = Sha256::of_reader(&mut &b"abc"[..]).unwrap();
        assert_eq!(address.algorithm, DigestAlgorithm::Sha256);
        assert_eq!(
            address.to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn incremental_updates_equal_one_update() {
        let mut split = Box::new(Sha256::new());
        split.update(b"forensic");
        split.update(b"-rs");
        let mut whole = Box::new(Sha256::new());
        whole.update(b"forensic-rs");
        assert_eq!(split.finish(), whole.finish());
    }
}
