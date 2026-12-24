mod device;
mod server;

use pqrkit::{Keyring, Wrapping, sealer_to};
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write, stdin, stdout};
use std::path::Path;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const USAGE: &str = "usage:
  pqrkit new     RING             create a keyring file
  pqrkit rotate  RING             start using a new key
  pqrkit ids     RING             list key ids, oldest first
  pqrkit forget  RING ID          delete an old key for good
  pqrkit bind    RING RECOVERY    also require this Windows account to open the ring
  pqrkit recover RING RECOVERY    allow this Windows account, using the recovery file
  pqrkit public  RING             write the public key to stdout
  pqrkit seal    RING [CONTEXT]   encrypt stdin to stdout
  pqrkit seal-to PUBLIC [CONTEXT] encrypt stdin to stdout with a public key file
  pqrkit open    RING [CONTEXT]   decrypt stdin to stdout
  pqrkit serve   RING [PORT]      run the local HTTP service (default port 7447)

The keyring file is protected by PQRKIT_KEY (64 hex digits) or PQRKIT_PASSWORD.";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if let Err(error) = run(&args) {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn run(args: &[&str]) -> Result<()> {
    match args {
        ["new", ring] => save(ring, &Keyring::new(), true),
        ["rotate", ring] => {
            let mut keyring = load(ring)?;
            println!("{}", hex(&keyring.rotate()));
            save(ring, &keyring, false)
        }
        ["ids", ring] => {
            load(ring)?
                .ids()
                .iter()
                .for_each(|id| println!("{}", hex(id)));
            Ok(())
        }
        ["forget", ring, id] => {
            let mut keyring = load(ring)?;
            keyring.forget(unhex(id).ok_or("an id has 16 hex digits")?)?;
            save(ring, &keyring, false)
        }
        ["bind", ring, recovery] => bind(ring, recovery),
        ["recover", ring, recovery] => {
            let text = Zeroizing::new(fs::read_to_string(recovery)?);
            let key = unhex(text.trim()).ok_or("a recovery file has 64 hex digits")?;
            device::store(ring, &Zeroizing::new(key))
        }
        ["public", ring] => Ok(stdout().write_all(load(ring)?.public_key())?),
        ["seal", ring, context @ ..] => seal(load(ring)?.sealer(optional(context)?.as_bytes())),
        ["seal-to", public, context @ ..] => seal(sealer_to(
            &fs::read(public)?,
            optional(context)?.as_bytes(),
        )?),
        ["open", ring, context @ ..] => {
            let mut opener = load(ring)?.opener(optional(context)?.as_bytes());
            pump(|part| Ok(opener.update(part)?))?;
            Ok(stdout().write_all(&opener.finish()?)?)
        }
        ["serve", ring, port @ ..] => {
            let port = optional(port)?;
            server::run(
                load(ring)?,
                if port.is_empty() { 7447 } else { port.parse()? },
            )
        }
        _ => Err(USAGE.into()),
    }
}

fn optional<'a>(args: &[&'a str]) -> Result<&'a str> {
    match args {
        [] => Ok(""),
        [value] => Ok(value),
        _ => Err(USAGE.into()),
    }
}

fn seal(mut sealer: pqrkit::Sealer) -> Result<()> {
    pump(|part| Ok(sealer.update(part)))?;
    Ok(stdout().write_all(&sealer.finish())?)
}

fn pump(mut transform: impl FnMut(&[u8]) -> Result<Vec<u8>>) -> Result<()> {
    let mut buffer = vec![0; 1 << 20];
    loop {
        match stdin().read(&mut buffer)? {
            0 => return Ok(()),
            len => stdout().write_all(&transform(&buffer[..len])?)?,
        }
    }
}

fn bind(ring: &str, recovery: &str) -> Result<()> {
    if std::env::var_os("PQRKIT_KEY").is_some() {
        return Err("bind works with PQRKIT_PASSWORD, not PQRKIT_KEY".into());
    }
    if device::path(ring).exists() {
        return Err("this keyring is already bound".into());
    }
    let keyring = load(ring)?;
    let mut key = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *key)?;
    write_new(recovery, Zeroizing::new(hex(&*key)).as_bytes())?;
    device::store(ring, &key)?;
    save(ring, &keyring, false).inspect_err(|_| drop(fs::remove_file(device::path(ring))))
}

fn with_wrapping<T>(ring: &str, use_it: impl FnOnce(Wrapping) -> T) -> Result<T> {
    if let Ok(key) = std::env::var("PQRKIT_KEY").map(Zeroizing::new) {
        let key = Zeroizing::new(unhex(&key).ok_or("PQRKIT_KEY must have 64 hex digits")?);
        return Ok(use_it(Wrapping::Key(&key)));
    }
    let password = std::env::var("PQRKIT_PASSWORD")
        .map(Zeroizing::new)
        .unwrap_or_default();
    if password.is_empty() {
        return Err("set PQRKIT_KEY or PQRKIT_PASSWORD".into());
    }
    if device::path(ring).exists() {
        let key = device::load(ring)?;
        return Ok(use_it(Wrapping::PasswordAndKey(&password, &key)));
    }
    Ok(use_it(Wrapping::Password(&password)))
}

fn load(path: &str) -> Result<Keyring> {
    let data = fs::read(path).map_err(|error| format!("{path}: {error}"))?;
    Ok(with_wrapping(path, |wrapping| {
        Keyring::import(&data, wrapping)
    })??)
}

fn save(path: &str, keyring: &Keyring, new: bool) -> Result<()> {
    let data = with_wrapping(path, |wrapping| keyring.export(wrapping))?;
    if new {
        return write_new(path, &data);
    }
    let target = format!("{path}.new");
    write_new(&target, &data)?;
    Ok(fs::rename(&target, path)?)
}

fn write_new(path: impl AsRef<Path>, data: &[u8]) -> Result<()> {
    let path = path.as_ref();
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    file.write_all(data)?;
    Ok(file.sync_all()?)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N || !text.is_ascii() {
        return None;
    }
    let mut bytes = [0; N];
    for (byte, pair) in bytes.iter_mut().zip(text.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(bytes)
}
