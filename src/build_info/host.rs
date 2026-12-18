//! Facts about the machine and process chunky is running on.

/// Runtime host details. Fields that cannot be read are `None` (logged as `unknown`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostInfo {
    /// Kernel name, release and machine, e.g. `Linux 6.12.1 x86_64`.
    pub os: String,
    pub cpus: Option<usize>,
    /// Tokio worker threads, `None` outside a runtime.
    pub runtime_workers: Option<usize>,
    pub pid: u32,
}

impl HostInfo {
    pub fn collect() -> Self {
        let cpus = std::thread::available_parallelism()
            .map(usize::from)
            .inspect_err(|e| log::warn!("could not determine the CPU count: {e}"))
            .ok();
        let runtime_workers = tokio::runtime::Handle::try_current()
            .map(|handle| handle.metrics().num_workers())
            .ok();
        Self {
            os: os_description(),
            cpus,
            runtime_workers,
            pid: std::process::id(),
        }
    }
}

/// `uname` where available (the kernel release matters for the zero-copy and `AF_PACKET` paths),
/// otherwise the compile-time OS and architecture.
fn os_description() -> String {
    #[cfg(unix)]
    match uname::describe() {
        Ok(desc) => return desc,
        Err(e) => log::warn!("uname failed, reporting the build target OS instead: {e}"),
    }
    format!("{} {}", std::env::consts::OS, std::env::consts::ARCH)
}

#[cfg(unix)]
mod uname {
    use std::ffi::CStr;
    use std::io;
    use std::mem::MaybeUninit;

    /// `"<sysname> <release> <machine>"` from `uname(2)`.
    pub fn describe() -> io::Result<String> {
        let mut uts = MaybeUninit::<libc::utsname>::zeroed();
        // SAFETY: `uts` points to writable storage for one `utsname`.
        if unsafe { libc::uname(uts.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `uname` succeeded, so every field is initialised (and it was zeroed before).
        let uts = unsafe { uts.assume_init() };
        Ok([&uts.sysname[..], &uts.release[..], &uts.machine[..]]
            .map(field_to_string)
            .join(" "))
    }

    /// Reads a NUL-terminated `utsname` field without trusting it to contain a NUL.
    fn field_to_string(field: &[libc::c_char]) -> String {
        // SAFETY: `c_char` and `u8` have the same size and alignment.
        let bytes = unsafe { std::slice::from_raw_parts(field.as_ptr().cast::<u8>(), field.len()) };
        CStr::from_bytes_until_nul(bytes)
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|_| String::from_utf8_lossy(bytes).into_owned())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn describe_reports_three_non_empty_fields() {
            let desc = describe().unwrap();
            let fields: Vec<_> = desc.split(' ').collect();
            assert_eq!(fields.len(), 3, "{desc}");
            assert!(fields.iter().all(|f| !f.is_empty()), "{desc}");
        }

        #[test]
        fn field_to_string_stops_at_nul() {
            let field = [
                b'a' as libc::c_char,
                b'b' as libc::c_char,
                0,
                b'x' as libc::c_char,
            ];
            assert_eq!(field_to_string(&field), "ab");
        }

        #[test]
        fn field_to_string_handles_a_missing_nul() {
            let field = [b'a' as libc::c_char, b'b' as libc::c_char];
            assert_eq!(field_to_string(&field), "ab");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_outside_a_runtime_has_no_workers() {
        let host = HostInfo::collect();
        assert_eq!(host.runtime_workers, None);
        assert_eq!(host.pid, std::process::id());
        assert!(!host.os.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn collect_inside_a_runtime_counts_its_workers() {
        assert_eq!(HostInfo::collect().runtime_workers, Some(3));
    }
}
