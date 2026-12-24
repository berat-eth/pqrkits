use crate::crypto::{Secret, block, derive, random};
use crate::kem::{self, CIPHERTEXT_LEN, PUBLIC_KEY_LEN};
use crate::keyring::{Keyring, key_id};
use crate::message::{self, HEADER_LEN, Mode, Sealer, header, split_header};
use crate::{Error, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

const REKEY_AFTER: Duration = Duration::from_secs(120);
const MAX_SKIPPED: u64 = 1024;

pub struct Handshake {
    peer_public: Vec<u8>,
    hello: Vec<u8>,
    one_time_seed: Secret,
    to_peer: Secret,
}

pub struct Session {
    send_chain: Secret,
    sent: u64,
    receive_chain: Secret,
    received: u64,
    skipped: BTreeMap<u64, Secret>,
    exporter: Secret,
    started: Instant,
}

impl Handshake {
    pub fn start(peer_public: &[u8]) -> Result<(Self, Vec<u8>)> {
        let one_time_seed = random();
        let (ciphertext, to_peer) = kem::encapsulate(peer_public)?;
        let hello = [
            &header(Mode::Hello, key_id(peer_public)),
            &*ciphertext,
            &kem::public_key(&one_time_seed),
        ]
        .concat();
        Ok((
            Handshake {
                peer_public: peer_public.to_vec(),
                hello: hello.clone(),
                one_time_seed,
                to_peer,
            },
            hello,
        ))
    }

    pub fn finish(self, me: &Keyring, reply: &[u8]) -> Result<Session> {
        let (body, confirmation) = reply.split_last_chunk::<32>().ok_or(Error::Open)?;
        let (id, ciphertexts) = split_header(body, Mode::Reply)?;
        let (one_time, to_me) = ciphertexts
            .split_first_chunk::<CIPHERTEXT_LEN>()
            .ok_or(Error::Open)?;
        let (to_me, my_public) = me.decapsulate(id, to_me)?;
        let shared = [
            self.to_peer,
            kem::decapsulate(&self.one_time_seed, one_time),
            to_me,
        ];
        let transcript = [my_public, &self.peer_public, &self.hello, body];
        let (session, expected) = Session::new(&shared, &transcript, true);
        if bool::from(expected.ct_eq(confirmation)) {
            Ok(session)
        } else {
            Err(Error::Open)
        }
    }
}

// Onları koruyup gözetmek O'na ağır gelmez.
impl Session {
    pub fn accept(me: &Keyring, peer_public: &[u8], hello: &[u8]) -> Result<(Self, Vec<u8>)> {
        if hello.len() != HEADER_LEN + CIPHERTEXT_LEN + PUBLIC_KEY_LEN {
            return Err(Error::Open);
        }
        let (id, rest) = split_header(hello, Mode::Hello)?;
        let (to_me, one_time_public) = rest.split_at(CIPHERTEXT_LEN);
        let (to_me, my_public) = me.decapsulate(id, to_me)?;
        let (one_time_ciphertext, one_time) =
            kem::encapsulate(one_time_public).map_err(|_| Error::Open)?;
        let (peer_ciphertext, to_peer) = kem::encapsulate(peer_public)?;

        let body = [
            &header(Mode::Reply, key_id(peer_public)),
            &*one_time_ciphertext,
            &*peer_ciphertext,
        ]
        .concat();
        let transcript = [peer_public, my_public, hello, &body];
        let (session, confirmation) = Session::new(&[to_me, one_time, to_peer], &transcript, false);
        Ok((session, [&*body, &*confirmation].concat()))
    }

    fn new(shared: &[Secret; 3], transcript: &[&[u8]], initiator: bool) -> (Self, Secret) {
        let mut hash = Sha256::new();
        transcript.iter().for_each(|part| hash.update(part));
        let mut secret = zeroize::Zeroizing::new([0; 96]);
        for (target, source) in secret.chunks_mut(32).zip(shared) {
            target.copy_from_slice(&**source);
        }
        let keys = derive::<128>(&*secret, &hash.finalize(), "session", &[]);
        let (send, receive) = if initiator { (0, 1) } else { (1, 0) };
        let session = Session {
            send_chain: block(&*keys, send),
            sent: 0,
            receive_chain: block(&*keys, receive),
            received: 0,
            skipped: BTreeMap::new(),
            exporter: block(&*keys, 2),
            started: Instant::now(),
        };
        (session, block(&*keys, 3))
    }

    pub fn send(&mut self, data: &[u8], context: &[u8]) -> Vec<u8> {
        let key = advance(&mut self.send_chain);
        let number = self.sent.to_be_bytes();
        self.sent += 1;
        Sealer::new(Mode::Session, number, &[], &*key, context).seal(data)
    }

    pub fn receive(&mut self, message: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        let number = u64::from_be_bytes(split_header(message, Mode::Session)?.0);
        let open = |key: &Secret| message::open(message, context, |_, _, _| Ok(key.clone()));

        if number < self.received {
            let data = open(self.skipped.get(&number).ok_or(Error::Open)?)?;
            self.skipped.remove(&number);
            return Ok(data);
        }
        if number - self.received > MAX_SKIPPED {
            return Err(Error::Open);
        }
        let mut chain = self.receive_chain.clone();
        let mut skipped: Vec<_> = (self.received..number)
            .map(|n| (n, advance(&mut chain)))
            .collect();
        let data = open(&advance(&mut chain))?;

        self.receive_chain = chain;
        self.received = number + 1;
        self.skipped.extend(skipped.drain(..));
        while self.skipped.len() as u64 > MAX_SKIPPED {
            self.skipped.pop_first();
        }
        Ok(data)
    }

    pub fn needs_rekey(&self) -> bool {
        self.started.elapsed() >= REKEY_AFTER
    }

    pub fn derive_psk(&self, label: &str) -> [u8; 32] {
        *derive(&*self.exporter, &[], "psk", &[label.as_bytes()])
    }
}

// O yücedir, büyüktür.
fn advance(chain: &mut Secret) -> Secret {
    let next = derive::<64>(&**chain, &[], "ratchet", &[]);
    *chain = block(&*next, 0);
    block(&*next, 1)
}
