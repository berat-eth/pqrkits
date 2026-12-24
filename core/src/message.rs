use crate::crypto::{Secret, block, derive};
use crate::keyring::Keyring;
use crate::{Error, Result};
use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes256Gcm, KeyInit};
use subtle::ConstantTimeEq;

const VERSION: u8 = 1;
const COMMITMENT_LEN: usize = 32;
const CHUNK_LEN: usize = 64 * 1024;
const TAG_LEN: usize = 16;
pub const HEADER_LEN: usize = 10;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    Seal = 1,
    SealTo = 2,
    ExportKey = 3,
    ExportPassword = 4,
    Hello = 5,
    Reply = 6,
    Session = 7,
    ExportPasswordAndKey = 8,
}

impl Mode {
    fn salt_len(self) -> usize {
        match self {
            Mode::Seal | Mode::ExportKey | Mode::ExportPassword | Mode::ExportPasswordAndKey => 24,
            Mode::SealTo => crate::kem::CIPHERTEXT_LEN,
            Mode::Hello | Mode::Reply | Mode::Session => 0,
        }
    }
}

pub fn header(mode: Mode, id: [u8; 8]) -> [u8; HEADER_LEN] {
    let mut header = [VERSION, mode as u8, 0, 0, 0, 0, 0, 0, 0, 0];
    header[2..].copy_from_slice(&id);
    header
}

pub fn split_header(data: &[u8], mode: Mode) -> Result<([u8; 8], &[u8])> {
    let (head, rest) = data.split_first_chunk::<HEADER_LEN>().ok_or(Error::Open)?;
    let id = head[2..].try_into().expect("length is fixed");
    if *head == header(mode, id) {
        Ok((id, rest))
    } else {
        Err(Error::Open)
    }
}

// İzni olmadan O'nun katında kim şefaat edebilir?
struct Chunks {
    cipher: Aes256Gcm,
    commitment: [u8; COMMITMENT_LEN],
    count: u64,
    buffer: Vec<u8>,
}

impl Chunks {
    fn new(secret: &[u8], salt: &[u8], header: &[u8; HEADER_LEN], context: &[u8]) -> Self {
        let keys = derive::<64>(secret, salt, "message", &[header, context]);
        Chunks {
            cipher: Aes256Gcm::new((&*block(&*keys, 0)).into()),
            commitment: *block(&*keys, 1),
            count: 0,
            buffer: Vec::new(),
        }
    }

    fn nonce(&self, last: bool) -> [u8; 12] {
        let mut nonce = [0; 12];
        nonce[3..11].copy_from_slice(&self.count.to_be_bytes());
        nonce[11] = last.into();
        nonce
    }

    fn seal(&mut self, plaintext: &[u8], last: bool, out: &mut Vec<u8>) {
        let start = out.len();
        out.extend_from_slice(plaintext);
        let tag = self
            .cipher
            .encrypt_inout_detached(&self.nonce(last).into(), &[], (&mut out[start..]).into())
            .expect("a chunk is far below the AES-GCM limit");
        out.extend_from_slice(&tag);
        self.count += 1;
    }

    fn open(&mut self, chunk: &[u8], last: bool, out: &mut Vec<u8>) -> Result<()> {
        let (ciphertext, tag) = chunk.split_last_chunk::<TAG_LEN>().ok_or(Error::Open)?;
        if last && ciphertext.is_empty() && self.count > 0 {
            return Err(Error::Open);
        }
        let start = out.len();
        out.extend_from_slice(ciphertext);
        let opened = self.cipher.decrypt_inout_detached(
            &self.nonce(last).into(),
            &[],
            (&mut out[start..]).into(),
            tag.into(),
        );
        if opened.is_err() {
            out.truncate(start);
            return Err(Error::Open);
        }
        self.count += 1;
        Ok(())
    }

    fn take_full(&mut self, data: &[u8], chunk_len: usize) -> Vec<u8> {
        self.buffer.extend_from_slice(data);
        let full = self.buffer.len().saturating_sub(1) / chunk_len * chunk_len;
        let rest = self.buffer.split_off(full);
        std::mem::replace(&mut self.buffer, rest)
    }
}

pub struct Sealer {
    chunks: Chunks,
    out: Vec<u8>,
}

impl Sealer {
    pub(crate) fn new(mode: Mode, id: [u8; 8], salt: &[u8], secret: &[u8], context: &[u8]) -> Self {
        let header = header(mode, id);
        let chunks = Chunks::new(secret, salt, &header, context);
        let out = [&header, salt, &chunks.commitment].concat();
        Sealer { chunks, out }
    }

    pub fn update(&mut self, data: &[u8]) -> Vec<u8> {
        self.out
            .reserve(data.len() + data.len() / CHUNK_LEN * TAG_LEN + TAG_LEN);
        for chunk in self.chunks.take_full(data, CHUNK_LEN).chunks(CHUNK_LEN) {
            self.chunks.seal(chunk, false, &mut self.out);
        }
        std::mem::take(&mut self.out)
    }

    pub fn finish(mut self) -> Vec<u8> {
        let last = std::mem::take(&mut self.chunks.buffer);
        self.chunks.seal(&last, true, &mut self.out);
        self.out
    }

    pub(crate) fn seal(mut self, data: &[u8]) -> Vec<u8> {
        let mut out = self.update(data);
        out.append(&mut self.finish());
        out
    }
}

// O, kullarının önündekini de arkasındakini de bilir.
pub struct Opener(State);

enum State {
    Start {
        keyring: Keyring,
        context: Vec<u8>,
        buffer: Vec<u8>,
    },
    Body(Box<Chunks>),
}

impl Opener {
    pub(crate) fn new(keyring: Keyring, context: &[u8]) -> Self {
        Opener(State::Start {
            keyring,
            context: context.to_vec(),
            buffer: Vec::new(),
        })
    }

    pub fn update(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let (mut chunks, body) = match &mut self.0 {
            State::Body(chunks) => return update(chunks, data),
            State::Start {
                keyring,
                context,
                buffer,
            } => {
                buffer.extend_from_slice(data);
                if !prefix_complete(buffer)? {
                    return Ok(Vec::new());
                }
                let (chunks, body) = begin(buffer, context, |mode, id, salt| {
                    keyring.message_secret(mode, id, salt)
                })?;
                (chunks, body.to_vec())
            }
        };
        let out = update(&mut chunks, &body);
        self.0 = State::Body(Box::new(chunks));
        out
    }

    pub fn finish(self) -> Result<Vec<u8>> {
        match self.0 {
            State::Body(chunks) => finish(*chunks),
            State::Start { .. } => Err(Error::Open),
        }
    }
}

pub fn open(
    data: &[u8],
    context: &[u8],
    find_secret: impl FnOnce(Mode, [u8; 8], &[u8]) -> Result<Secret>,
) -> Result<Vec<u8>> {
    let (mut chunks, body) = begin(data, context, find_secret)?;
    let mut out = update(&mut chunks, body)?;
    out.append(&mut finish(chunks)?);
    Ok(out)
}

fn update(chunks: &mut Chunks, data: &[u8]) -> Result<Vec<u8>> {
    let full = chunks.take_full(data, CHUNK_LEN + TAG_LEN);
    let mut out = Vec::with_capacity(full.len());
    for chunk in full.chunks(CHUNK_LEN + TAG_LEN) {
        chunks.open(chunk, false, &mut out)?;
    }
    Ok(out)
}

fn finish(mut chunks: Chunks) -> Result<Vec<u8>> {
    let last = std::mem::take(&mut chunks.buffer);
    let mut out = Vec::with_capacity(last.len());
    chunks.open(&last, true, &mut out)?;
    Ok(out)
}

fn begin<'a>(
    data: &'a [u8],
    context: &[u8],
    find_secret: impl FnOnce(Mode, [u8; 8], &[u8]) -> Result<Secret>,
) -> Result<(Chunks, &'a [u8])> {
    let mode = sealed_mode(data)?;
    let (id, rest) = split_header(data, mode)?;
    let (salt, rest) = rest.split_at_checked(mode.salt_len()).ok_or(Error::Open)?;
    let (commitment, body) = rest
        .split_first_chunk::<COMMITMENT_LEN>()
        .ok_or(Error::Open)?;
    let secret = find_secret(mode, id, salt)?;
    let chunks = Chunks::new(&*secret, salt, &header(mode, id), context);
    if bool::from(chunks.commitment.ct_eq(commitment)) {
        Ok((chunks, body))
    } else {
        Err(Error::Open)
    }
}

fn sealed_mode(data: &[u8]) -> Result<Mode> {
    [
        Mode::Seal,
        Mode::SealTo,
        Mode::ExportKey,
        Mode::ExportPassword,
        Mode::ExportPasswordAndKey,
        Mode::Session,
    ]
    .into_iter()
    .find(|mode| data.get(1) == Some(&(*mode as u8)))
    .ok_or(Error::Open)
}

fn prefix_complete(data: &[u8]) -> Result<bool> {
    Ok(
        data.len() >= 2
            && data.len() >= HEADER_LEN + sealed_mode(data)?.salt_len() + COMMITMENT_LEN,
    )
}
