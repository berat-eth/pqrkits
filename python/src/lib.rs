use pqrkit::Wrapping;
use pyo3::create_exception;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use std::borrow::Cow;

create_exception!(
    pqrkit,
    OpenError,
    PyValueError,
    "Wrong key, wrong context or damaged data."
);

type Bytes = Cow<'static, [u8]>;

fn fail(error: pqrkit::Error) -> PyErr {
    match error {
        pqrkit::Error::Open => OpenError::new_err(error.to_string()),
        pqrkit::Error::Input(reason) => PyValueError::new_err(reason),
    }
}

fn finished() -> PyErr {
    PyValueError::new_err("already finished")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(FromPyObject)]
enum Secret {
    Password(String),
    Key([u8; 32]),
}

impl Secret {
    fn wrapping<'a>(&'a self, device_key: &'a Option<[u8; 32]>) -> PyResult<Wrapping<'a>> {
        match (self, device_key) {
            (Secret::Password(password), _) if password.is_empty() => {
                Err(PyValueError::new_err("the password is empty"))
            }
            (Secret::Password(password), None) => Ok(Wrapping::Password(password)),
            (Secret::Password(password), Some(key)) => Ok(Wrapping::PasswordAndKey(password, key)),
            (Secret::Key(key), None) => Ok(Wrapping::Key(key)),
            (Secret::Key(_), Some(_)) => {
                Err(PyValueError::new_err("a device key needs a password"))
            }
        }
    }
}

#[pyclass]
struct Keyring(pqrkit::Keyring);

#[pymethods]
impl Keyring {
    #[new]
    fn new() -> Self {
        Keyring(pqrkit::Keyring::new())
    }

    #[staticmethod]
    #[pyo3(signature = (data, secret, device_key = None))]
    fn load(data: &[u8], secret: Secret, device_key: Option<[u8; 32]>) -> PyResult<Self> {
        pqrkit::Keyring::import(data, secret.wrapping(&device_key)?)
            .map(Keyring)
            .map_err(fail)
    }

    #[pyo3(signature = (secret, device_key = None))]
    fn export(&self, secret: Secret, device_key: Option<[u8; 32]>) -> PyResult<Bytes> {
        Ok(self.0.export(secret.wrapping(&device_key)?).into())
    }

    #[getter]
    fn ids(&self) -> Vec<String> {
        self.0.ids().iter().map(|id| hex(id)).collect()
    }

    #[getter]
    fn public_key(&self) -> Bytes {
        self.0.public_key().to_vec().into()
    }

    fn rotate(&mut self) -> String {
        hex(&self.0.rotate())
    }

    fn forget(&mut self, id: &str) -> PyResult<()> {
        let known = self.0.ids().into_iter().find(|known| hex(known) == id);
        self.0
            .forget(known.ok_or_else(|| PyValueError::new_err("unknown key id"))?)
            .map_err(fail)
    }

    #[pyo3(signature = (data, context = ""))]
    fn seal(&self, data: &[u8], context: &str) -> Bytes {
        self.0.seal(data, context.as_bytes()).into()
    }

    #[pyo3(signature = (data, context = ""))]
    fn open(&self, data: &[u8], context: &str) -> PyResult<Bytes> {
        self.0
            .open(data, context.as_bytes())
            .map(Into::into)
            .map_err(fail)
    }

    #[pyo3(signature = (context = ""))]
    fn sealer(&self, context: &str) -> Sealer {
        Sealer(Some(self.0.sealer(context.as_bytes())))
    }

    #[pyo3(signature = (context = ""))]
    fn opener(&self, context: &str) -> Opener {
        Opener(Some(self.0.opener(context.as_bytes())))
    }
}

#[pyfunction]
#[pyo3(signature = (public_key, data, context = ""))]
fn seal_to(public_key: &[u8], data: &[u8], context: &str) -> PyResult<Bytes> {
    pqrkit::seal_to(public_key, data, context.as_bytes())
        .map(Into::into)
        .map_err(fail)
}

#[pyfunction]
#[pyo3(signature = (public_key, context = ""))]
fn sealer_to(public_key: &[u8], context: &str) -> PyResult<Sealer> {
    pqrkit::sealer_to(public_key, context.as_bytes())
        .map(|sealer| Sealer(Some(sealer)))
        .map_err(fail)
}

#[pyclass]
struct Sealer(Option<pqrkit::Sealer>);

#[pymethods]
impl Sealer {
    fn update(&mut self, data: &[u8]) -> PyResult<Bytes> {
        Ok(self.0.as_mut().ok_or_else(finished)?.update(data).into())
    }

    fn finish(&mut self) -> PyResult<Bytes> {
        Ok(self.0.take().ok_or_else(finished)?.finish().into())
    }
}

#[pyclass]
struct Opener(Option<pqrkit::Opener>);

#[pymethods]
impl Opener {
    fn update(&mut self, data: &[u8]) -> PyResult<Bytes> {
        self.0
            .as_mut()
            .ok_or_else(finished)?
            .update(data)
            .map(Into::into)
            .map_err(fail)
    }

    fn finish(&mut self) -> PyResult<Bytes> {
        self.0
            .take()
            .ok_or_else(finished)?
            .finish()
            .map(Into::into)
            .map_err(fail)
    }
}

#[pyclass]
struct Handshake {
    state: Option<pqrkit::Handshake>,
    #[pyo3(get)]
    hello: Bytes,
}

#[pymethods]
impl Handshake {
    #[new]
    fn new(peer_public_key: &[u8]) -> PyResult<Self> {
        let (state, hello) = pqrkit::Handshake::start(peer_public_key).map_err(fail)?;
        Ok(Handshake {
            state: Some(state),
            hello: hello.into(),
        })
    }

    fn finish(&mut self, me: &Keyring, reply: &[u8]) -> PyResult<Session> {
        let state = self.state.take().ok_or_else(finished)?;
        Ok(Session {
            state: state.finish(&me.0, reply).map_err(fail)?,
            reply: Bytes::default(),
        })
    }
}

#[pyclass]
struct Session {
    state: pqrkit::Session,
    #[pyo3(get)]
    reply: Bytes,
}

#[pymethods]
impl Session {
    #[staticmethod]
    fn accept(me: &Keyring, peer_public_key: &[u8], hello: &[u8]) -> PyResult<Self> {
        let (state, reply) =
            pqrkit::Session::accept(&me.0, peer_public_key, hello).map_err(fail)?;
        Ok(Session {
            state,
            reply: reply.into(),
        })
    }

    #[getter]
    fn needs_rekey(&self) -> bool {
        self.state.needs_rekey()
    }

    #[pyo3(signature = (data, context = ""))]
    fn send(&mut self, data: &[u8], context: &str) -> Bytes {
        self.state.send(data, context.as_bytes()).into()
    }

    #[pyo3(signature = (message, context = ""))]
    fn receive(&mut self, message: &[u8], context: &str) -> PyResult<Bytes> {
        self.state
            .receive(message, context.as_bytes())
            .map(Into::into)
            .map_err(fail)
    }

    fn derive_psk(&self, label: &str) -> Bytes {
        self.state.derive_psk(label).to_vec().into()
    }
}

#[pymodule]
#[pyo3(name = "pqrkit")]
fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("OpenError", module.py().get_type::<OpenError>())?;
    module.add_class::<Keyring>()?;
    module.add_class::<Sealer>()?;
    module.add_class::<Opener>()?;
    module.add_class::<Handshake>()?;
    module.add_class::<Session>()?;
    module.add_function(wrap_pyfunction!(seal_to, module)?)?;
    module.add_function(wrap_pyfunction!(sealer_to, module)?)
}
