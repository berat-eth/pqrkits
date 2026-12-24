use napi::bindgen_prelude::{Buffer, Either, Result};
use napi::{Error, Status};
use napi_derive::napi;
use pqrkit::Wrapping;
use zeroize::Zeroizing;

#[napi]
pub type Data = Either<String, Buffer>;

fn bytes(data: &Data) -> &[u8] {
    match data {
        Either::A(text) => text.as_bytes(),
        Either::B(buffer) => buffer,
    }
}

fn context(context: &Option<String>) -> &[u8] {
    context.as_deref().unwrap_or_default().as_bytes()
}

fn fail(reason: impl ToString) -> Error {
    Error::new(Status::GenericFailure, reason.to_string())
}

fn finished() -> Error {
    fail("already finished")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn with_secret<T>(
    secret: &Data,
    device_key: &Option<Buffer>,
    use_it: impl FnOnce(Wrapping) -> T,
) -> Result<T> {
    let key = |bytes: &[u8]| {
        <[u8; 32]>::try_from(bytes)
            .map(Zeroizing::new)
            .map_err(|_| fail("a key must have 32 bytes"))
    };
    match (secret, device_key) {
        (Either::A(password), _) if password.is_empty() => Err(fail("the password is empty")),
        (Either::A(password), None) => Ok(use_it(Wrapping::Password(password))),
        (Either::A(password), Some(device_key)) => Ok(use_it(Wrapping::PasswordAndKey(
            password,
            &*key(device_key)?,
        ))),
        (Either::B(secret), None) => Ok(use_it(Wrapping::Key(&*key(secret)?))),
        (Either::B(_), Some(_)) => Err(fail("a device key needs a password")),
    }
}

#[napi]
pub struct Keyring(pqrkit::Keyring);

#[napi]
impl Keyring {
    #[napi(constructor)]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Keyring(pqrkit::Keyring::new())
    }

    #[napi(factory)]
    pub fn import(data: Buffer, secret: Data, device_key: Option<Buffer>) -> Result<Self> {
        with_secret(&secret, &device_key, |wrapping| {
            pqrkit::Keyring::import(&data, wrapping)
        })?
        .map(Keyring)
        .map_err(fail)
    }

    #[napi]
    pub fn export(&self, secret: Data, device_key: Option<Buffer>) -> Result<Buffer> {
        Ok(with_secret(&secret, &device_key, |wrapping| self.0.export(wrapping))?.into())
    }

    #[napi(getter)]
    pub fn ids(&self) -> Vec<String> {
        self.0.ids().iter().map(|id| hex(id)).collect()
    }

    #[napi(getter)]
    pub fn public_key(&self) -> Buffer {
        self.0.public_key().into()
    }

    #[napi]
    pub fn rotate(&mut self) -> String {
        hex(&self.0.rotate())
    }

    #[napi]
    pub fn forget(&mut self, id: String) -> Result<()> {
        let known = self.0.ids().into_iter().find(|known| hex(known) == id);
        self.0
            .forget(known.ok_or_else(|| fail("unknown key id"))?)
            .map_err(fail)
    }

    #[napi]
    pub fn seal(&self, data: Data, context: Option<String>) -> Buffer {
        self.0.seal(bytes(&data), self::context(&context)).into()
    }

    #[napi]
    pub fn open(&self, data: Buffer, context: Option<String>) -> Result<Buffer> {
        self.0
            .open(&data, self::context(&context))
            .map(Into::into)
            .map_err(fail)
    }

    #[napi]
    pub fn sealer(&self, context: Option<String>) -> Sealer {
        Sealer(Some(self.0.sealer(self::context(&context))))
    }

    #[napi]
    pub fn opener(&self, context: Option<String>) -> Opener {
        Opener(Some(self.0.opener(self::context(&context))))
    }
}

#[napi]
pub fn seal_to(public_key: Buffer, data: Data, context: Option<String>) -> Result<Buffer> {
    pqrkit::seal_to(&public_key, bytes(&data), self::context(&context))
        .map(Into::into)
        .map_err(fail)
}

#[napi]
pub fn sealer_to(public_key: Buffer, context: Option<String>) -> Result<Sealer> {
    pqrkit::sealer_to(&public_key, self::context(&context))
        .map(|sealer| Sealer(Some(sealer)))
        .map_err(fail)
}

#[napi]
pub struct Sealer(Option<pqrkit::Sealer>);

#[napi]
impl Sealer {
    #[napi]
    pub fn update(&mut self, data: Data) -> Result<Buffer> {
        Ok(self
            .0
            .as_mut()
            .ok_or_else(finished)?
            .update(bytes(&data))
            .into())
    }

    #[napi]
    pub fn finish(&mut self) -> Result<Buffer> {
        Ok(self.0.take().ok_or_else(finished)?.finish().into())
    }
}

#[napi]
pub struct Opener(Option<pqrkit::Opener>);

#[napi]
impl Opener {
    #[napi]
    pub fn update(&mut self, data: Buffer) -> Result<Buffer> {
        self.0
            .as_mut()
            .ok_or_else(finished)?
            .update(&data)
            .map(Into::into)
            .map_err(fail)
    }

    #[napi]
    pub fn finish(&mut self) -> Result<Buffer> {
        self.0
            .take()
            .ok_or_else(finished)?
            .finish()
            .map(Into::into)
            .map_err(fail)
    }
}

#[napi]
pub struct Handshake {
    state: Option<pqrkit::Handshake>,
    hello: Vec<u8>,
}

#[napi]
impl Handshake {
    #[napi(constructor)]
    pub fn new(peer_public_key: Buffer) -> Result<Self> {
        let (state, hello) = pqrkit::Handshake::start(&peer_public_key).map_err(fail)?;
        Ok(Handshake {
            state: Some(state),
            hello,
        })
    }

    #[napi(getter)]
    pub fn hello(&self) -> Buffer {
        self.hello.clone().into()
    }

    #[napi]
    pub fn finish(&mut self, me: &Keyring, reply: Buffer) -> Result<Session> {
        let state = self.state.take().ok_or_else(finished)?;
        Ok(Session {
            state: state.finish(&me.0, &reply).map_err(fail)?,
            reply: Vec::new(),
        })
    }
}

#[napi]
pub struct Session {
    state: pqrkit::Session,
    reply: Vec<u8>,
}

#[napi]
impl Session {
    #[napi(factory)]
    pub fn accept(me: &Keyring, peer_public_key: Buffer, hello: Buffer) -> Result<Self> {
        let (state, reply) =
            pqrkit::Session::accept(&me.0, &peer_public_key, &hello).map_err(fail)?;
        Ok(Session { state, reply })
    }

    #[napi(getter)]
    pub fn reply(&self) -> Buffer {
        self.reply.clone().into()
    }

    #[napi(getter)]
    pub fn needs_rekey(&self) -> bool {
        self.state.needs_rekey()
    }

    #[napi]
    pub fn send(&mut self, data: Data, context: Option<String>) -> Buffer {
        self.state
            .send(bytes(&data), self::context(&context))
            .into()
    }

    #[napi]
    pub fn receive(&mut self, message: Buffer, context: Option<String>) -> Result<Buffer> {
        self.state
            .receive(&message, self::context(&context))
            .map(Into::into)
            .map_err(fail)
    }

    #[napi]
    pub fn derive_psk(&self, label: String) -> Buffer {
        self.state.derive_psk(&label).to_vec().into()
    }
}
