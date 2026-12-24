use crate::{Result, write_new};
use std::path::PathBuf;
use zeroize::Zeroizing;

type Key = Zeroizing<[u8; 32]>;

pub fn path(ring: &str) -> PathBuf {
    format!("{ring}.device").into()
}

pub fn store(ring: &str, key: &Key) -> Result<()> {
    write_new(path(ring), &dpapi::protect(&**key)?)
}

pub fn load(ring: &str) -> Result<Key> {
    let key = dpapi::unprotect(&std::fs::read(path(ring))?)
        .map_err(|error| format!("this Windows account cannot open the device key: {error}"))?;
    let key = key.as_slice().try_into();
    Ok(Zeroizing::new(
        key.map_err(|_| "the device key is damaged")?,
    ))
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod dpapi {
    use crate::Result;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };
    use zeroize::{Zeroize, Zeroizing};

    pub fn protect(data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        convert(data, |input, output| unsafe {
            CryptProtectData(
                input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                output,
            )
        })
    }

    pub fn unprotect(data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        convert(data, |input, output| unsafe {
            CryptUnprotectData(
                input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                output,
            )
        })
    }

    fn convert(
        data: &[u8],
        call: impl FnOnce(*const CRYPT_INTEGER_BLOB, *mut CRYPT_INTEGER_BLOB) -> i32,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let input = CRYPT_INTEGER_BLOB {
            cbData: data.len().try_into()?,
            pbData: data.as_ptr().cast_mut(),
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        if call(&input, &mut output) == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let bytes =
            unsafe { std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize) };
        let copy = Zeroizing::new(bytes.to_vec());
        bytes.zeroize();
        unsafe { LocalFree(output.pbData.cast()) };
        Ok(copy)
    }
}

#[cfg(not(windows))]
mod dpapi {
    use crate::Result;
    use zeroize::Zeroizing;

    pub fn protect(_: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        Err("device binding is only available on Windows".into())
    }

    pub fn unprotect(_: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        protect(&[])
    }
}
