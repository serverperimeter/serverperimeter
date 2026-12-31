//! Values of the FreeBSD kernel (`sysctl`), where Linux has /proc.

fn raw(name: &str) -> Result<Vec<u8>, String> {
    let c = std::ffi::CString::new(name).map_err(|e| e.to_string())?;
    let failed = || format!("sysctl {name}: {}", std::io::Error::last_os_error());
    let mut len = 0usize;
    // SAFETY: with a null buffer sysctlbyname only stores the size of the value in `len`.
    if unsafe { libc::sysctlbyname(c.as_ptr(), std::ptr::null_mut(), &mut len, std::ptr::null(), 0) } != 0 {
        return Err(failed());
    }
    let mut buf = vec![0u8; len];
    // SAFETY: `buf` has room for the `len` bytes the kernel may write.
    if unsafe { libc::sysctlbyname(c.as_ptr(), buf.as_mut_ptr().cast(), &mut len, std::ptr::null(), 0) } != 0 {
        return Err(failed());
    }
    buf.truncate(len);
    Ok(buf)
}

#[cfg(feature = "pro")]
pub fn text(name: &str) -> Result<String, String> {
    Ok(String::from_utf8_lossy(&raw(name)?).trim_matches(['\0', '\n', ' ']).to_string())
}

/// A counter of 4 or 8 bytes.
pub fn number(name: &str) -> Result<u64, String> {
    let b = raw(name)?;
    match b.len() {
        4 => Ok(u64::from(u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))),
        8 => Ok(u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])),
        n => Err(format!("sysctl {name}: {n} bytes")),
    }
}

/// An array of 8-byte counters.
pub fn numbers(name: &str) -> Result<Vec<u64>, String> {
    Ok(raw(name)?.chunks_exact(8).map(|b| u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])).collect())
}
