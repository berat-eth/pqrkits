use crate::crypto::{Secret, block, derive, random};
use crate::kem;
use crate::message::{self, Mode, Opener, Sealer};
use crate::{Error, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub type KeyId = [u8; 8];

const ARGON2_MEMORY_KIB: u32 = 256 * 1024;
const ARGON2_PASSES: u32 = 4;
const MAX_ARGON2_MEMORY_KIB: u32 = 1024 * 1024;
const MAX_ARGON2_PASSES: u32 = 16;

pub enum Wrapping<'a> {
    Key(&'a [u8; 32]),
    Password(&'a str),
    PasswordAndKey(&'a str, &'a [u8; 32]),
}

#[derive(Clone)]
struct Key {
    id: KeyId,
    seed: Secret,
    seal: Secret,
    public: Vec<u8>,
}

impl Key {
    fn new(seed: Secret) -> Self {
        let public = kem::public_key(&derive(&*seed, &[], "kem", &[]));
        Key {
            id: key_id(&public),
            seal: derive(&*seed, &[], "seal", &[]),
            seed,
            public,
        }
    }
}

#[derive(Clone)]
pub struct Keyring {
    keys: Vec<Key>,
}

// Onlar, O'nun ilminden ancak dilediği kadarını kavrayabilirler.
impl Keyring {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Keyring {
            keys: vec![Key::new(random())],
        }
    }

    fn current(&self) -> &Key {
        self.keys.last().expect("a keyring is never empty")
    }

    fn find(&self, id: KeyId) -> Result<&Key> {
        self.keys.iter().find(|key| key.id == id).ok_or(Error::Open)
    }

    pub fn ids(&self) -> Vec<KeyId> {
        self.keys.iter().map(|key| key.id).collect()
    }

    pub fn public_key(&self) -> &[u8] {
        &self.current().public
    }

    pub fn rotate(&mut self) -> KeyId {
        self.keys.push(Key::new(random()));
        self.current().id
    }

    pub fn forget(&mut self, id: KeyId) -> Result<()> {
        if self.current().id == id {
            return Err(Error::Input("rotate before forgetting the key in use"));
        }
        let index = self
            .keys
            .iter()
            .position(|key| key.id == id)
            .ok_or(Error::Input("unknown key id"))?;
        self.keys.remove(index);
        Ok(())
    }

    pub fn seal(&self, data: &[u8], context: &[u8]) -> Vec<u8> {
        self.sealer(context).seal(data)
    }

    pub fn sealer(&self, context: &[u8]) -> Sealer {
        let key = self.current();
        Sealer::new(Mode::Seal, key.id, &*random::<24>(), &*key.seal, context)
    }

    pub fn open(&self, data: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        message::open(data, context, |mode, id, salt| {
            self.message_secret(mode, id, salt)
        })
    }

    pub fn opener(&self, context: &[u8]) -> Opener {
        Opener::new(self.clone(), context)
    }

    pub(crate) fn message_secret(&self, mode: Mode, id: KeyId, salt: &[u8]) -> Result<Secret> {
        match mode {
            Mode::Seal => Ok(self.find(id)?.seal.clone()),
            Mode::SealTo => Ok(self.decapsulate(id, salt)?.0),
            _ => Err(Error::Open),
        }
    }

    pub(crate) fn decapsulate(&self, id: KeyId, ciphertext: &[u8]) -> Result<(Secret, &[u8])> {
        let key = self.find(id)?;
        let ciphertext = ciphertext.try_into().map_err(|_| Error::Open)?;
        Ok((
            kem::decapsulate(&derive(&*key.seed, &[], "kem", &[]), ciphertext),
            &key.public,
        ))
    }

    pub fn export(&self, wrapping: Wrapping) -> Vec<u8> {
        let salt = random::<24>();
        let cost = wrapping.cost();
        let secret = wrapping
            .secret(cost, &*salt)
            .expect("the default cost is valid");
        let seeds = Zeroizing::new(
            self.keys
                .iter()
                .flat_map(|key| *key.seed)
                .collect::<Vec<u8>>(),
        );
        Sealer::new(wrapping.mode(), cost, &*salt, &*secret, &[]).seal(&seeds)
    }

    pub fn import(data: &[u8], wrapping: Wrapping) -> Result<Self> {
        let seeds = Zeroizing::new(message::open(data, &[], |stored, cost, salt| {
            if stored != wrapping.mode() {
                return Err(Error::Open);
            }
            wrapping.secret(cost, salt)
        })?);
        if seeds.is_empty() || seeds.len() % 32 != 0 {
            return Err(Error::Open);
        }
        Ok(Keyring {
            keys: seeds
                .chunks(32)
                .map(|seed| Key::new(block(seed, 0)))
                .collect(),
        })
    }
}

impl Wrapping<'_> {
    fn mode(&self) -> Mode {
        match self {
            Wrapping::Key(_) => Mode::ExportKey,
            Wrapping::Password(_) => Mode::ExportPassword,
            Wrapping::PasswordAndKey(..) => Mode::ExportPasswordAndKey,
        }
    }

    fn cost(&self) -> [u8; 8] {
        match self {
            Wrapping::Key(_) => [0; 8],
            _ => ((u64::from(ARGON2_MEMORY_KIB) << 32) | u64::from(ARGON2_PASSES)).to_be_bytes(),
        }
    }

    fn secret(&self, cost: [u8; 8], salt: &[u8]) -> Result<Secret> {
        match self {
            Wrapping::Key(key) => Ok(Zeroizing::new(**key)),
            Wrapping::Password(password) => stretch(password, &[], cost, salt),
            Wrapping::PasswordAndKey(password, key) => stretch(password, *key, cost, salt),
        }
    }
}

fn stretch(password: &str, key: &[u8], cost: [u8; 8], salt: &[u8]) -> Result<Secret> {
    let (memory, passes) = match u64::from_be_bytes(cost) {
        0 => (64 * 1024, 3),
        cost => ((cost >> 32) as u32, cost as u32),
    };
    if memory > MAX_ARGON2_MEMORY_KIB || passes > MAX_ARGON2_PASSES {
        return Err(Error::Open);
    }
    let params = Params::new(memory, passes, 1, Some(32)).map_err(|_| Error::Open)?;
    let mut secret = Zeroizing::new([0; 32]);
    Argon2::new_with_secret(key, Algorithm::Argon2id, Version::V0x13, params)
        .and_then(|argon2| argon2.hash_password_into(password.as_bytes(), salt, &mut *secret))
        .map_err(|_| Error::Open)?;
    Ok(secret)
}

pub fn key_id(public_key: &[u8]) -> KeyId {
    *Sha256::digest(public_key)
        .first_chunk()
        .expect("a digest has 32 bytes")
}

// O'nun kürsüsü gökleri ve yeri kaplamıştır.
pub fn seal_to(public_key: &[u8], data: &[u8], context: &[u8]) -> Result<Vec<u8>> {
    Ok(sealer_to(public_key, context)?.seal(data))
}

pub fn sealer_to(public_key: &[u8], context: &[u8]) -> Result<Sealer> {
    let (ciphertext, shared) = kem::encapsulate(public_key)?;
    Ok(Sealer::new(
        Mode::SealTo,
        key_id(public_key),
        &ciphertext,
        &*shared,
        context,
    ))
}
