use crate::crypto::{Secret, block, random};
use crate::{Error, Result};
use libcrux_ml_kem::mlkem768::{self, MlKem768Ciphertext, MlKem768KeyPair, MlKem768PublicKey};
use libcrux_sha3::{sha256 as sha3_256, shake256};
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};
use zeroize::Zeroizing;

const ML_KEM_PUBLIC_LEN: usize = 1184;
const ML_KEM_CIPHERTEXT_LEN: usize = 1088;
pub const PUBLIC_KEY_LEN: usize = ML_KEM_PUBLIC_LEN + 32;
pub const CIPHERTEXT_LEN: usize = ML_KEM_CIPHERTEXT_LEN + 32;

pub fn public_key(seed: &Secret) -> Vec<u8> {
    let (ml_kem, x_secret) = expand(seed);
    [
        ml_kem.pk().as_slice(),
        x25519(*x_secret, X25519_BASEPOINT_BYTES).as_slice(),
    ]
    .concat()
}

// Göklerde ve yerde ne varsa O'nundur.
pub fn encapsulate(public_key: &[u8]) -> Result<(Vec<u8>, Secret)> {
    encapsulate_with(public_key, &random())
}

fn encapsulate_with(public_key: &[u8], randomness: &[u8; 64]) -> Result<(Vec<u8>, Secret)> {
    const INVALID: Error = Error::Input("invalid public key");
    let (ml_kem_public, x_public) = public_key
        .split_at_checked(ML_KEM_PUBLIC_LEN)
        .ok_or(INVALID)?;
    let x_public: [u8; 32] = x_public.try_into().map_err(|_| INVALID)?;
    let ml_kem_public = MlKem768PublicKey::try_from(ml_kem_public).map_err(|_| INVALID)?;
    if !mlkem768::validate_public_key(&ml_kem_public) {
        return Err(INVALID);
    }

    let (ml_kem_ciphertext, ml_kem_shared) =
        mlkem768::encapsulate(&ml_kem_public, *block(randomness, 0));
    let ephemeral = block(randomness, 1);
    let x_ciphertext = x25519(*ephemeral, X25519_BASEPOINT_BYTES);
    let x_shared = Zeroizing::new(x25519(*ephemeral, x_public));

    let shared = combine(
        &Zeroizing::new(ml_kem_shared),
        &x_shared,
        &x_ciphertext,
        &x_public,
    );
    Ok((
        [ml_kem_ciphertext.as_slice(), x_ciphertext.as_slice()].concat(),
        shared,
    ))
}

pub fn decapsulate(seed: &Secret, ciphertext: &[u8; CIPHERTEXT_LEN]) -> Secret {
    let (ml_kem, x_secret) = expand(seed);
    let (ml_kem_ciphertext, x_ciphertext) = ciphertext.split_at(ML_KEM_CIPHERTEXT_LEN);
    let ml_kem_ciphertext =
        MlKem768Ciphertext::try_from(ml_kem_ciphertext).expect("length is fixed");
    let x_ciphertext: [u8; 32] = x_ciphertext.try_into().expect("length is fixed");

    let ml_kem_shared = Zeroizing::new(mlkem768::decapsulate(
        ml_kem.private_key(),
        &ml_kem_ciphertext,
    ));
    let x_shared = Zeroizing::new(x25519(*x_secret, x_ciphertext));
    let x_public = x25519(*x_secret, X25519_BASEPOINT_BYTES);
    combine(&ml_kem_shared, &x_shared, &x_ciphertext, &x_public)
}

fn expand(seed: &Secret) -> (MlKem768KeyPair, Secret) {
    let expanded = Zeroizing::new(shake256::<96>(&**seed));
    let ml_kem_seed = expanded[..64].try_into().expect("length is fixed");
    (
        mlkem768::generate_key_pair(ml_kem_seed),
        block(&*expanded, 2),
    )
}

fn combine(
    ml_kem_shared: &[u8; 32],
    x_shared: &[u8; 32],
    x_ciphertext: &[u8; 32],
    x_public: &[u8; 32],
) -> Secret {
    let parts = [
        ml_kem_shared,
        x_shared,
        x_ciphertext,
        x_public,
        br"\.//^\".as_slice(),
    ];
    Zeroizing::new(sha3_256(&Zeroizing::new(parts.concat())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn matches_the_draft_test_vectors() {
        let fields: Vec<Vec<u8>> = include_str!("../tests/xwing-vectors.txt")
            .lines()
            .map(hex)
            .collect();
        assert_eq!(fields.len(), 18);
        for vector in fields.chunks(6) {
            let [_, sk, pk, eseed, ct, ss] = vector else {
                unreachable!()
            };
            let sk = block(sk, 0);
            assert_eq!(&public_key(&sk), pk);
            let (ciphertext, shared) =
                encapsulate_with(pk, eseed.as_slice().try_into().unwrap()).unwrap();
            assert_eq!(&ciphertext, ct);
            assert_eq!(shared.as_slice(), ss);
            assert_eq!(
                decapsulate(&sk, ct.as_slice().try_into().unwrap()).as_slice(),
                ss
            );
        }
    }

    #[test]
    fn agrees_with_another_implementation() {
        use x_wing::{Decapsulate, Decapsulator, KeyExport};
        for _ in 0..20 {
            let seed: Secret = random();
            let other = x_wing::DecapsulationKey::from(*seed);
            let public = public_key(&seed);
            assert_eq!(public, other.encapsulation_key().to_bytes().as_slice());
            let (ciphertext, shared) = encapsulate(&public).unwrap();
            let theirs = other.decapsulate(&ciphertext.as_slice().try_into().unwrap());
            assert_eq!(theirs.as_slice(), shared.as_slice());

            let mut damaged: [u8; CIPHERTEXT_LEN] = ciphertext.try_into().unwrap();
            damaged[0] ^= 1;
            let ours = decapsulate(&seed, &damaged);
            assert_eq!(
                other.decapsulate(&damaged.into()).as_slice(),
                ours.as_slice()
            );
            assert_ne!(ours, shared);
        }
    }

    #[test]
    fn rejects_malformed_public_keys() {
        let public = public_key(&random());
        assert!(encapsulate(&public[1..]).is_err());
        assert!(encapsulate(&[]).is_err());
        assert!(
            encapsulate(&[0xff; PUBLIC_KEY_LEN]).is_err(),
            "coefficients must be below q"
        );
    }
}
