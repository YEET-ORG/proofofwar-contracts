//! MagicBlock VRF proof check, equal to `solana_vrf_api::verify::verify_vrf` at commit
//! 4c6c97d150ba. The upstream crate links curve25519-dalek scalar code and heap buffers (about
//! 10 KB) only to reduce one hash modulo the group order. The tests below compare every part with it.
use pow_kit::sha;

const ATTEMPTS: u16 = 512;
const ADD: u64 = 0;
const MUL: u64 = 2;
const BASEPOINT: [u8; 32] = [
    226, 242, 174, 10, 106, 188, 78, 113, 168, 132, 169, 97, 197, 0, 81, 95, 88, 227, 11, 106, 165,
    130, 221, 141, 182, 166, 89, 69, 224, 141, 45, 118,
];
/// Group order `2^252 + 27742317777372353535851937790883648493`, least significant limb first.
const ORDER: [u64; 4] = [0x5812_631a_5cf5_d3ed, 0x14de_f9de_a2f7_9cd6, 0, 1 << 60];

/// Ristretto syscalls. Curve id 1 is Ristretto.
#[cfg(target_os = "solana")]
mod curve {
    use pinocchio::syscalls::{sol_curve_group_op, sol_curve_validate_point};
    #[inline(never)]
    pub fn valid(point: &[u8; 32]) -> bool {
        // SAFETY: all pointers are valid for the sizes the syscalls use (32 bytes; result unused).
        unsafe { sol_curve_validate_point(1, point.as_ptr(), &mut 0u8) == 0 }
    }
    #[inline(never)]
    pub fn op(op: u64, left: &[u8; 32], right: &[u8; 32]) -> Option<[u8; 32]> {
        let mut out = [0u8; 32];
        // SAFETY: as above, with a 32-byte output.
        let code =
            unsafe { sol_curve_group_op(1, op, left.as_ptr(), right.as_ptr(), out.as_mut_ptr()) };
        (code == 0).then_some(out)
    }
}
#[cfg(test)]
mod curve {
    use solana_curve25519::{ristretto::*, scalar::PodScalar};
    pub fn valid(point: &[u8; 32]) -> bool {
        validate_ristretto(&PodRistrettoPoint(*point))
    }
    pub fn op(op: u64, left: &[u8; 32], right: &[u8; 32]) -> Option<[u8; 32]> {
        let right = PodRistrettoPoint(*right);
        match op {
            super::ADD => add_ristretto(&PodRistrettoPoint(*left), &right),
            _ => multiply_ristretto(&PodScalar(*left), &right),
        }
        .map(|p| p.0)
    }
}
/// Nothing runs the program natively outside the tests.
#[cfg(not(any(target_os = "solana", test)))]
mod curve {
    pub fn valid(_: &[u8; 32]) -> bool {
        false
    }
    pub fn op(_: u64, _: &[u8; 32], _: &[u8; 32]) -> Option<[u8; 32]> {
        None
    }
}
pub use curve::valid;

/// 32-byte little-endian number modulo the group order. At most 15 subtractions, because
/// `2^256 < 16 * order`.
#[inline(always)]
fn reduce(bytes: &[u8; 32]) -> [u8; 32] {
    let mut x = [0u64; 4];
    for (limb, chunk) in x.iter_mut().zip(bytes.chunks_exact(8)) {
        *limb = u64::from_le_bytes(chunk.try_into().unwrap());
    }
    loop {
        let mut next = [0u64; 4];
        let mut borrow = false;
        for i in 0..4 {
            let (a, first) = x[i].overflowing_sub(ORDER[i]);
            let (a, second) = a.overflowing_sub(borrow as u64);
            next[i] = a;
            borrow = first | second;
        }
        if borrow {
            break;
        }
        x = next;
    }
    let mut out = [0u8; 32];
    for (chunk, limb) in out.chunks_exact_mut(8).zip(x) {
        chunk.copy_from_slice(&limb.to_le_bytes());
    }
    out
}

/// `s * point == commitment + c * image`
#[inline(never)]
fn equation(
    s: &[u8; 32],
    point: &[u8; 32],
    commitment: &[u8; 32],
    c: &[u8; 32],
    image: &[u8; 32],
) -> bool {
    let (Some(left), Some(scaled)) = (curve::op(MUL, s, point), curve::op(MUL, c, image)) else {
        return false;
    };
    curve::op(ADD, commitment, &scaled) == Some(left)
}

/// `proof` is output32, base commitment32, hash commitment32, scalar32.
pub fn verify(key: &[u8; 32], input: &[u8; 32], proof: &[u8; 128]) -> bool {
    let part = |offset| pow_kit::key_at(proof, offset);
    let (output, commitment_base, commitment_hash, s) = (part(0), part(32), part(64), part(96));
    let Some(h) = (0..ATTEMPTS)
        .map(|counter| {
            sha(&[
                b"VRF-Ephem-v2-HashToRistretto",
                &counter.to_le_bytes(),
                input,
            ])
        })
        .find(valid)
    else {
        return false;
    };
    let challenge = sha(&[
        b"VRF-Ephem-Challenge",
        output,
        commitment_base,
        commitment_hash,
        key,
        input,
    ]);
    let c = reduce(&sha(&[b"VRF-Ephem-HashToScalar", &challenge]));
    equation(s, &BASEPOINT, commitment_base, &c, key)
        && equation(s, &h, commitment_hash, &c, output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::{
        constants::RISTRETTO_BASEPOINT_POINT as G, ristretto::CompressedRistretto, Scalar,
    };
    use solana_curve25519::{ristretto::PodRistrettoPoint as Point, scalar::PodScalar};

    /// Deterministic bytes; the seed makes a failure reproducible.
    fn bytes(seed: u64, label: &[u8]) -> [u8; 32] {
        sha(&[label, &seed.to_le_bytes()])
    }
    fn upstream(key: &[u8; 32], input: &[u8; 32], proof: &[u8; 128]) -> bool {
        let at = |o: usize| <[u8; 32]>::try_from(&proof[o..o + 32]).unwrap();
        solana_vrf_api::verify::verify_vrf(
            &Point(*key),
            input,
            &Point(at(0)),
            (&Point(at(32)), &Point(at(64)), &PodScalar(at(96))),
        )
    }
    fn prove(seed: u64) -> ([u8; 32], [u8; 32], [u8; 128]) {
        let secret = Scalar::from_bytes_mod_order(bytes(seed, b"secret"));
        let nonce = Scalar::from_bytes_mod_order(bytes(seed, b"nonce"));
        let input = bytes(seed, b"input");
        let h = (0..ATTEMPTS)
            .map(|c| sha(&[b"VRF-Ephem-v2-HashToRistretto", &c.to_le_bytes(), &input]))
            .find_map(|p| CompressedRistretto(p).decompress())
            .unwrap();
        let key = (secret * G).compress().0;
        let points = [secret * h, nonce * G, nonce * h].map(|p| p.compress().0);
        let challenge = sha(&[
            b"VRF-Ephem-Challenge",
            &points[0],
            &points[1],
            &points[2],
            &key,
            &input,
        ]);
        let c = Scalar::from_bytes_mod_order(sha(&[b"VRF-Ephem-HashToScalar", &challenge]));
        let mut proof = [0; 128];
        for (chunk, part) in proof
            .chunks_exact_mut(32)
            .zip(points.iter().chain([&(nonce + c * secret).to_bytes()]))
        {
            chunk.copy_from_slice(part);
        }
        (key, input, proof)
    }

    #[test]
    fn reduction_matches_dalek() {
        let order: [u8; 32] = {
            let mut o = [0; 32];
            for (chunk, limb) in o.chunks_exact_mut(8).zip(ORDER) {
                chunk.copy_from_slice(&limb.to_le_bytes());
            }
            o
        };
        let mut cases = std::vec![[0; 32], [0xff; 32], order];
        // Every multiple of the order that fits, and its neighbours.
        let mut multiple = [0u8; 32];
        for _ in 0..15 {
            let mut carry = 0u16;
            for (m, o) in multiple.iter_mut().zip(order) {
                carry += *m as u16 + o as u16;
                *m = carry as u8;
                carry >>= 8;
            }
            assert_eq!(carry, 0);
            for delta in [-1i16, 0, 1] {
                let mut near = multiple;
                let mut rest = delta;
                for b in near.iter_mut() {
                    let v = *b as i16 + rest;
                    *b = v as u8;
                    rest = v >> 8;
                }
                cases.push(near);
            }
        }
        cases.extend((0..20_000).map(|i| bytes(i, b"reduce")));
        for case in cases {
            assert_eq!(
                reduce(&case),
                Scalar::from_bytes_mod_order(case).to_bytes(),
                "{case:?}"
            );
        }
    }

    #[test]
    fn decisions_match_upstream() {
        for seed in 0..40 {
            let (key, input, proof) = prove(seed);
            assert!(upstream(&key, &input, &proof) && verify(&key, &input, &proof));
            let check = |key: &[u8; 32], input: &[u8; 32], proof: &[u8; 128]| {
                assert!(!upstream(key, input, proof));
                assert!(!verify(key, input, proof));
            };
            // Any flipped bit, in valid and in undecodable positions.
            for i in 0..128 {
                let mut bad = proof;
                bad[i] ^= 1 << (seed % 8);
                check(&key, &input, &bad);
            }
            for i in 0..32 {
                let mut bad = key;
                bad[i] ^= 1 << (seed % 8);
                check(&bad, &input, &proof);
                let mut bad = input;
                bad[i] ^= 1 << (seed % 8);
                check(&key, &bad, &proof);
            }
            // Parts of another proof, and the same scalar plus the group order (not canonical).
            let (other_key, other_input, other) = prove(seed + 1000);
            check(&other_key, &input, &proof);
            check(&key, &other_input, &proof);
            for part in 0..4 {
                let mut bad = proof;
                bad[part * 32..][..32].copy_from_slice(&other[part * 32..][..32]);
                check(&key, &input, &bad);
            }
            let mut bad = proof;
            let mut carry = 0u16;
            for (i, b) in bad[96..].iter_mut().enumerate() {
                carry += *b as u16 + ORDER[i / 8].to_le_bytes()[i % 8] as u16;
                *b = carry as u8;
                carry >>= 8;
            }
            check(&key, &input, &bad);
            check(&key, &input, &[0; 128]);
            check(&key, &input, &[0xff; 128]);
            check(&[0; 32], &input, &proof);
        }
    }

    #[test]
    fn basepoint_and_point_validation_match() {
        assert_eq!(BASEPOINT, G.compress().0);
        assert!(valid(&BASEPOINT) && !valid(&[0xff; 32]));
    }
}
