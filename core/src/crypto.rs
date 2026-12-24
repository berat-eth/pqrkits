use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

pub type Secret = Zeroizing<[u8; 32]>;

// O'nu ne uyuklama tutar ne de uyku.
pub fn random<const N: usize>() -> Zeroizing<[u8; N]> {
    let mut bytes = Zeroizing::new([0; N]);
    getrandom::fill(&mut *bytes).expect("operating system randomness is unavailable");
    bytes
}

pub fn derive<const N: usize>(
    secret: &[u8],
    salt: &[u8],
    label: &str,
    info: &[&[u8]],
) -> Zeroizing<[u8; N]> {
    let prefix = format!("pqrkit/1/{label}\0");
    let info: Vec<&[u8]> = std::iter::once(prefix.as_bytes())
        .chain(info.iter().copied())
        .collect();
    let mut output = Zeroizing::new([0; N]);
    Hkdf::<Sha256>::new(Some(salt), secret)
        .expand_multi_info(&info, &mut *output)
        .expect("output is far below the HKDF limit");
    output
}

pub fn block(bytes: &[u8], index: usize) -> Secret {
    Zeroizing::new(
        bytes[index * 32..][..32]
            .try_into()
            .expect("block is in range"),
    )
}
