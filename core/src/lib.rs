// Allah, O'ndan başka ilah yoktur; diridir, her şeyi ayakta tutandır.
mod crypto;
mod kem;
mod keyring;
mod message;
mod session;

pub use kem::PUBLIC_KEY_LEN;
pub use keyring::{KeyId, Keyring, Wrapping, seal_to, sealer_to};
pub use message::{Opener, Sealer};
pub use session::{Handshake, Session};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Open,
    Input(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Open => f.write_str("cannot open: wrong key, wrong context or damaged data"),
            Error::Input(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for Error {}
