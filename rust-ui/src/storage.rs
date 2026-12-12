//! User-bound encrypted state, compatible with the existing Python DPAPI vault.
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::Path;

const MAGIC: &[u8] = b"PROXYCONFIG-DPAPI-1\n";
const MAX_VAULT_BYTES: u64 = 512 * 1024 * 1024;

#[cfg(windows)]
fn crypt(data: &[u8], decrypt: bool) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    if data.len() > u32::MAX as usize {
        return Err("vault_too_large".into());
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        if decrypt {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptProtectData(
                &input,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if ok == 0 {
        return Err(if decrypt {
            "dpapi_decrypt_failed"
        } else {
            "dpapi_encrypt_failed"
        }
        .into());
    }
    let result =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe {
        LocalFree(output.pbData as *mut std::ffi::c_void);
    }
    Ok(result)
}

#[cfg(not(windows))]
fn crypt(_data: &[u8], _decrypt: bool) -> Result<Vec<u8>, String> {
    Err("windows_dpapi_required".into())
}

pub fn load(root: &Path, default: Value) -> Result<Value, String> {
    let path = root.join("workspace.dat");
    match fs::metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(default),
        Err(_) => return Err("vault_read_failed".into()),
        Ok(info) if !info.is_file() || info.len() > MAX_VAULT_BYTES => {
            return Err("vault_format_invalid".into())
        }
        Ok(_) => {}
    }
    let content = fs::read(path).map_err(|_| "vault_read_failed".to_string())?;
    if !content.starts_with(MAGIC) {
        return Err("vault_format_invalid".into());
    }
    let mut plain = crypt(&content[MAGIC.len()..], true)?;
    let state: Result<Value, _> = serde_json::from_slice(&plain);
    plain.fill(0);
    let state = state.map_err(|_| "vault_state_invalid".to_string())?;
    if !state.is_object() {
        return Err("vault_state_invalid".into());
    }
    Ok(state)
}

#[cfg(windows)]
fn replace(from: &Path, to: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };
    let from: Vec<u16> = from.as_os_str().encode_wide().chain(Some(0)).collect();
    let to: Vec<u16> = to.as_os_str().encode_wide().chain(Some(0)).collect();
    let ok = unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err("vault_save_failed".into())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn replace(from: &Path, to: &Path) -> Result<(), String> {
    fs::rename(from, to).map_err(|_| "vault_save_failed".to_string())
}

pub fn save(root: &Path, workspace: &Value) -> Result<(), String> {
    if !workspace.is_object() {
        return Err("vault_state_invalid".into());
    }
    let mut plain = serde_json::to_vec(workspace).map_err(|_| "vault_state_invalid".to_string())?;
    let encrypted = crypt(&plain, false);
    plain.fill(0);
    let encrypted = encrypted?;
    if encrypted.len() as u64 > MAX_VAULT_BYTES {
        return Err("vault_too_large".into());
    }
    fs::create_dir_all(root).map_err(|_| "vault_save_failed".to_string())?;
    let mut temporary = tempfile::Builder::new()
        .prefix(".vault-")
        .tempfile_in(root)
        .map_err(|_| "vault_save_failed".to_string())?;
    temporary
        .write_all(MAGIC)
        .and_then(|_| temporary.write_all(&encrypted))
        .and_then(|_| temporary.flush())
        .and_then(|_| temporary.as_file().sync_all())
        .map_err(|_| "vault_save_failed".to_string())?;
    // Close the handle before replacement on Windows; TempPath removes an uncommitted file.
    let temporary = temporary.into_temp_path();
    replace(&temporary, &root.join("workspace.dat"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn absent_vault_returns_default() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            load(dir.path(), json!({"version":1})).unwrap(),
            json!({"version":1})
        );
    }

    #[test]
    fn plaintext_is_rejected_without_mutation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("workspace.dat");
        let bytes = br#"{"private":"fictional"}"#;
        fs::write(&path, bytes).unwrap();
        assert_eq!(
            load(dir.path(), json!({})).unwrap_err(),
            "vault_format_invalid"
        );
        assert_eq!(fs::read(path).unwrap(), bytes);
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_roundtrip_and_atomic_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let value = json!({"version":1,"sources":[{"url":"https://example.invalid/mock-token"}],"records":[]});
        save(dir.path(), &value).unwrap();
        let raw = fs::read(dir.path().join("workspace.dat")).unwrap();
        assert!(raw.starts_with(MAGIC));
        assert!(!String::from_utf8_lossy(&raw).contains("mock-token"));
        assert_eq!(load(dir.path(), json!({})).unwrap(), value);
        let next = json!({"version":1,"sources":[]});
        save(dir.path(), &next).unwrap();
        assert_eq!(load(dir.path(), json!({})).unwrap(), next);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn invalid_save_preserves_last_vault_and_corruption_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), &json!({"version":1})).unwrap();
        let path = dir.path().join("workspace.dat");
        let before = fs::read(&path).unwrap();
        assert_eq!(
            save(dir.path(), &json!([])).unwrap_err(),
            "vault_state_invalid"
        );
        assert_eq!(fs::read(&path).unwrap(), before);
        fs::write(&path, [MAGIC, b"corrupted"].concat()).unwrap();
        assert_eq!(
            load(dir.path(), json!({})).unwrap_err(),
            "dpapi_decrypt_failed"
        );
    }
}
