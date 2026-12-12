//! Sandbox manager: start a stdio MCP server with filesystem and network limits.
//!
//! `sentinel run --sandbox [--allow-read DIR]... [--allow-write DIR]... [--allow-net]`
//!
//! - **Windows**: the server runs in an AppContainer (one per server, `sentinel.mcp.<id>`).
//!   An AppContainer process can read only what is granted to it or to "ALL APPLICATION
//!   PACKAGES" (Windows and Program Files are; your user profile, `~/.ssh` and other
//!   drives are not). It has no network unless `--allow-net` adds the `internetClient`
//!   capability, and loopback is always blocked. SENTINEL grants the container SID access
//!   to the executable and to each `--allow-read` / `--allow-write` path (an ACL entry
//!   that only this container can use). A Job Object kills the whole process tree when
//!   the proxy exits or the server is quarantined.
//!   Limits: per-host network allow-lists need firewall rules (admin), so network is all or
//!   nothing here; egress *arguments* are still checked by the policy. Runtimes installed
//!   under the user profile (nvm, pyenv, npx caches) need `--allow-read` for their folder.
//! - **Linux**: bubblewrap (`bwrap`): system directories read-only, allowed paths bound,
//!   private /tmp, new network namespace unless `--allow-net`.
//! - **macOS**: `sandbox-exec` with a deny-by-default profile.
//!
//! Linux and macOS wrappers are built and unit-tested here but not yet run in CI.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

#[derive(Debug, Clone, Default)]
pub struct Spec {
    pub allow_read: Vec<PathBuf>,
    pub allow_write: Vec<PathBuf>,
    pub allow_net: bool,
}

/// A running MCP server: plain child process or sandboxed.
pub struct ServerProcess {
    inner: Inner,
    stdin: Option<Box<dyn Write + Send>>,
    stdout: Option<Box<dyn Read + Send>>,
}

enum Inner {
    Std(Child),
    #[cfg(windows)]
    Win(win::Sandboxed),
}

impl ServerProcess {
    pub fn take_stdin(&mut self) -> Option<Box<dyn Write + Send>> {
        self.stdin.take()
    }

    pub fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>> {
        self.stdout.take()
    }

    /// `Some(code)` once the server has exited (`None` code: killed by a signal).
    pub fn try_wait(&mut self) -> std::io::Result<Option<Option<i32>>> {
        match &mut self.inner {
            Inner::Std(c) => Ok(c.try_wait()?.map(|s| s.code())),
            #[cfg(windows)]
            Inner::Win(w) => Ok(w.try_wait().map(Some)),
        }
    }

    /// Kill the server and, when sandboxed, everything it started.
    pub fn kill(&mut self) {
        match &mut self.inner {
            Inner::Std(c) => {
                let _ = c.kill();
            }
            #[cfg(windows)]
            Inner::Win(w) => w.terminate(),
        }
    }
}

fn absolute(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

fn from_child(mut child: Child) -> Result<ServerProcess, String> {
    let stdin = child.stdin.take().ok_or("server stdin unavailable")?;
    let stdout = child.stdout.take().ok_or("server stdout unavailable")?;
    Ok(ServerProcess {
        inner: Inner::Std(child),
        stdin: Some(Box::new(stdin)),
        stdout: Some(Box::new(stdout)),
    })
}

/// Start the server, sandboxed when `spec` is given.
pub fn spawn(
    program: &Path,
    args: &[String],
    spec: Option<&Spec>,
    server_id: &str,
) -> Result<ServerProcess, String> {
    let Some(spec) = spec else {
        let child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("could not start `{}`: {e}", program.display()))?;
        return from_child(child);
    };
    #[cfg(windows)]
    {
        let (w, stdin, stdout) = win::spawn(program, args, spec, server_id)?;
        Ok(ServerProcess {
            inner: Inner::Win(w),
            stdin: Some(Box::new(stdin)),
            stdout: Some(Box::new(stdout)),
        })
    }
    #[cfg(not(windows))]
    {
        let _ = server_id;
        let (wrapper, wargs) = if cfg!(target_os = "macos") {
            macos_wrapper(program, args, spec)
        } else {
            linux_wrapper(program, args, spec)?
        };
        let child = Command::new(&wrapper)
            .args(wargs)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("could not start the sandbox (`{wrapper}`): {e}"))?;
        from_child(child)
    }
}

/// bubblewrap arguments: `bwrap <args> -- program args...`
#[cfg_attr(windows, allow(dead_code))]
pub fn linux_args(program: &Path, args: &[String], spec: &Spec) -> Vec<String> {
    let mut a: Vec<String> = Vec::new();
    for dir in [
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/lib32",
        "/etc",
        "/opt",
        "/nix/store",
    ] {
        a.extend(["--ro-bind-try".into(), dir.into(), dir.into()]);
    }
    a.extend(["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"].map(String::from));
    if let Some(parent) = absolute(program).parent() {
        let p = parent.display().to_string();
        a.extend(["--ro-bind-try".into(), p.clone(), p]);
    }
    for p in &spec.allow_read {
        let p = absolute(p).display().to_string();
        a.extend(["--ro-bind".into(), p.clone(), p]);
    }
    for p in &spec.allow_write {
        let p = absolute(p).display().to_string();
        a.extend(["--bind".into(), p.clone(), p]);
    }
    a.push("--unshare-all".into());
    if spec.allow_net {
        a.push("--share-net".into());
    }
    a.extend(["--die-with-parent", "--new-session", "--"].map(String::from));
    a.push(program.display().to_string());
    a.extend(args.iter().cloned());
    a
}

#[cfg(not(windows))]
fn linux_wrapper(
    program: &Path,
    args: &[String],
    spec: &Spec,
) -> Result<(String, Vec<String>), String> {
    let found = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join("bwrap").is_file()))
        .unwrap_or(false);
    if !found {
        return Err("--sandbox needs bubblewrap (`bwrap`) on Linux: install it (e.g. apt install bubblewrap)".into());
    }
    Ok(("bwrap".into(), linux_args(program, args, spec)))
}

/// A deny-by-default Seatbelt profile.
#[cfg_attr(windows, allow(dead_code))]
pub fn macos_profile(program: &Path, spec: &Spec) -> String {
    let q = |p: &Path| {
        format!(
            "(subpath \"{}\")",
            absolute(p)
                .display()
                .to_string()
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
        )
    };
    let mut read: Vec<String> = [
        "/usr",
        "/bin",
        "/sbin",
        "/System",
        "/Library",
        "/opt",
        "/private/etc",
        "/private/var/db",
        "/dev",
    ]
    .iter()
    .map(|d| q(Path::new(d)))
    .collect();
    if let Some(parent) = absolute(program).parent() {
        read.push(q(parent));
    }
    read.extend(spec.allow_read.iter().map(|p| q(p)));
    let write: Vec<String> = spec.allow_write.iter().map(|p| q(p)).collect();
    let mut prof = String::from("(version 1)\n(deny default)\n(allow process-exec process-fork signal sysctl-read mach-lookup ipc-posix-shm)\n");
    prof.push_str(&format!(
        "(allow file-read* (literal \"/\") {} {})\n",
        read.join(" "),
        write.join(" ")
    ));
    prof.push_str("(allow file-write* (subpath \"/private/tmp\") (subpath \"/private/var/folders\") (literal \"/dev/null\")");
    if !write.is_empty() {
        prof.push(' ');
        prof.push_str(&write.join(" "));
    }
    prof.push_str(")\n");
    if spec.allow_net {
        prof.push_str("(allow network*)\n");
    }
    prof
}

#[cfg(not(windows))]
fn macos_wrapper(program: &Path, args: &[String], spec: &Spec) -> (String, Vec<String>) {
    let mut a = vec![
        "-p".to_owned(),
        macos_profile(program, spec),
        program.display().to_string(),
    ];
    a.extend(args.iter().cloned());
    ("sandbox-exec".into(), a)
}

#[cfg(windows)]
#[allow(unsafe_code)] // Win32 FFI; every block carries a SAFETY note.
mod win {
    use super::Spec;
    use std::ffi::c_void;
    use std::fs::File;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use std::path::{Path, PathBuf};

    use windows_sys::Win32::Foundation::{
        CloseHandle, DuplicateHandle, LocalFree, SetHandleInformation, DUPLICATE_SAME_ACCESS,
        HANDLE, HANDLE_FLAG_INHERIT, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSidToSidW, GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW,
        EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, TRUSTEE_IS_SID,
        TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::Isolation::{
        CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
    };
    use windows_sys::Win32::Security::{
        FreeSid, ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE, PSECURITY_DESCRIPTOR,
        SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES,
        SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    };
    use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, GetExitCodeProcess,
        InitializeProcThreadAttributeList, ResumeThread, UpdateProcThreadAttribute,
        WaitForSingleObject, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
        EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
        STARTF_USESTDHANDLES, STARTUPINFOEXW,
    };

    const ATTR_HANDLE_LIST: usize = 0x0002_0002;
    const ATTR_SECURITY_CAPABILITIES: usize = 0x0002_0009;
    const SE_GROUP_ENABLED: u32 = 0x4;
    const ALREADY_EXISTS: i32 = 0x8007_00B7_u32 as i32;
    const READ_EXECUTE: u32 = 0x8000_0000 | 0x2000_0000; // GENERIC_READ | GENERIC_EXECUTE
    const READ_WRITE: u32 = READ_EXECUTE | 0x4000_0000 | 0x0001_0000; // + GENERIC_WRITE | DELETE

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(Some(0)).collect()
    }

    fn os_err(what: &str) -> String {
        format!("{what}: {}", std::io::Error::last_os_error())
    }

    /// Owned handle, closed on drop.
    struct Owned(HANDLE);
    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: we own the handle and close it once.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    /// Owned SID from CreateAppContainerProfile / Derive... (FreeSid).
    struct ContainerSid(*mut c_void);
    impl Drop for ContainerSid {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: allocated by the AppContainer API, freed once.
                unsafe {
                    FreeSid(self.0);
                }
            }
        }
    }

    /// Owned SID from ConvertStringSidToSid (LocalFree).
    struct LocalSid(*mut c_void);
    impl Drop for LocalSid {
        fn drop(&mut self) {
            // SAFETY: allocated by ConvertStringSidToSidW, freed once.
            unsafe {
                LocalFree(self.0);
            }
        }
    }

    pub struct Sandboxed {
        process: Owned,
        job: Owned,
        exit: Option<i32>,
    }

    // SAFETY: process and job handles may be used from any thread.
    unsafe impl Send for Sandboxed {}

    impl Sandboxed {
        pub fn try_wait(&mut self) -> Option<i32> {
            if self.exit.is_some() {
                return self.exit;
            }
            // SAFETY: valid process handle owned by self.
            unsafe {
                if WaitForSingleObject(self.process.0, 0) == WAIT_OBJECT_0 {
                    let mut code = 0u32;
                    GetExitCodeProcess(self.process.0, &mut code);
                    self.exit = Some(code as i32);
                }
            }
            self.exit
        }

        pub fn terminate(&self) {
            // SAFETY: valid job handle owned by self.
            unsafe {
                TerminateJobObject(self.job.0, 1);
            }
        }
    }

    fn container_sid(name: &str) -> Result<ContainerSid, String> {
        let wname = wide(name.as_ref());
        let display = wide("SENTINEL sandboxed MCP server".as_ref());
        let mut sid: *mut c_void = std::ptr::null_mut();
        // SAFETY: NUL-terminated strings; `sid` receives an allocation owned by ContainerSid.
        let hr = unsafe {
            CreateAppContainerProfile(
                wname.as_ptr(),
                display.as_ptr(),
                display.as_ptr(),
                std::ptr::null(),
                0,
                &mut sid,
            )
        };
        if hr == ALREADY_EXISTS {
            // SAFETY: as above.
            let hr = unsafe { DeriveAppContainerSidFromAppContainerName(wname.as_ptr(), &mut sid) };
            if hr < 0 {
                return Err(format!("DeriveAppContainerSid: HRESULT {hr:#x}"));
            }
        } else if hr < 0 {
            return Err(format!("CreateAppContainerProfile: HRESULT {hr:#x}"));
        }
        Ok(ContainerSid(sid))
    }

    /// Add an ACE for `sid` to `path` (inherited by children when it is a directory).
    fn grant(path: &Path, sid: *mut c_void, access: u32) -> Result<(), String> {
        let wpath = wide(path.as_os_str());
        let inherit = if path.is_dir() {
            SUB_CONTAINERS_AND_OBJECTS_INHERIT
        } else {
            NO_INHERITANCE
        };
        // SAFETY: Win32 ACL editing; every allocation is released with LocalFree.
        unsafe {
            let mut old: *mut ACL = std::ptr::null_mut();
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let rc = GetNamedSecurityInfoW(
                wpath.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut old,
                std::ptr::null_mut(),
                &mut sd,
            );
            if rc != 0 {
                return Err(format!(
                    "{}: reading permissions failed (error {rc})",
                    path.display()
                ));
            }
            let ea = EXPLICIT_ACCESS_W {
                grfAccessPermissions: access,
                grfAccessMode: GRANT_ACCESS,
                grfInheritance: inherit,
                Trustee: TRUSTEE_W {
                    pMultipleTrustee: std::ptr::null_mut(),
                    MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                    TrusteeForm: TRUSTEE_IS_SID,
                    TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
                    ptstrName: sid.cast(),
                },
            };
            let mut new: *mut ACL = std::ptr::null_mut();
            let rc = SetEntriesInAclW(1, &ea, old, &mut new);
            if rc != 0 {
                LocalFree(sd);
                return Err(format!(
                    "{}: building permissions failed (error {rc})",
                    path.display()
                ));
            }
            let rc = SetNamedSecurityInfoW(
                wpath.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                new,
                std::ptr::null(),
            );
            LocalFree(new.cast());
            LocalFree(sd);
            if rc != 0 {
                return Err(format!(
                    "{}: granting the sandbox access failed (error {rc}); do you own it?",
                    path.display()
                ));
            }
        }
        Ok(())
    }

    fn system_owned(p: &Path) -> bool {
        let s = p.display().to_string().to_ascii_lowercase();
        [
            "\\windows\\",
            "\\program files\\",
            "\\program files (x86)\\",
        ]
        .iter()
        .any(|d| s.contains(d))
    }

    /// Quote one argument by the MSVC CommandLineToArgvW rules.
    pub fn quote(arg: &str) -> String {
        if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\u{b}', '"']) {
            return arg.to_owned();
        }
        let mut out = String::from("\"");
        let mut backslashes = 0;
        for c in arg.chars() {
            match c {
                '\\' => backslashes += 1,
                '"' => {
                    out.push_str(&"\\".repeat(backslashes * 2 + 1));
                    out.push('"');
                    backslashes = 0;
                }
                _ => {
                    out.push_str(&"\\".repeat(backslashes));
                    out.push(c);
                    backslashes = 0;
                }
            }
        }
        out.push_str(&"\\".repeat(backslashes * 2));
        out.push('"');
        out
    }

    fn command_line(program: &Path, args: &[String]) -> String {
        let mut parts = vec![quote(&program.display().to_string())];
        parts.extend(args.iter().map(|a| quote(a)));
        let line = parts.join(" ");
        let ext = program
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if ext == "cmd" || ext == "bat" {
            let comspec =
                std::env::var("ComSpec").unwrap_or_else(|_| r"C:\Windows\System32\cmd.exe".into());
            format!("{} /d /s /c \"{line}\"", quote(&comspec))
        } else {
            line
        }
    }

    fn pipe() -> Result<(Owned, Owned), String> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: 1,
        };
        let (mut r, mut w): (HANDLE, HANDLE) = (std::ptr::null_mut(), std::ptr::null_mut());
        // SAFETY: out-pointers to locals; handles owned by the returned values.
        if unsafe { CreatePipe(&mut r, &mut w, &sa, 0) } == 0 {
            return Err(os_err("CreatePipe"));
        }
        Ok((Owned(r), Owned(w)))
    }

    fn no_inherit(h: &Owned) {
        // SAFETY: valid handle owned by the caller.
        unsafe {
            SetHandleInformation(h.0, HANDLE_FLAG_INHERIT, 0);
        }
    }

    pub fn spawn(
        program: &Path,
        args: &[String],
        spec: &Spec,
        server_id: &str,
    ) -> Result<(Sandboxed, File, File), String> {
        let name: String = format!("sentinel.mcp.{server_id}")
            .chars()
            .take(64)
            .collect();
        let sid = container_sid(&name)?;

        // Access: the executable itself, then the allow-lists.
        let exe = super::absolute(program);
        if !system_owned(&exe) {
            grant(&exe, sid.0, READ_EXECUTE)?;
        }
        for p in &spec.allow_read {
            grant(&super::absolute(p), sid.0, READ_EXECUTE)?;
        }
        for p in &spec.allow_write {
            grant(&super::absolute(p), sid.0, READ_WRITE)?;
        }

        // Network capabilities: internetClient, privateNetworkClientServer.
        let mut cap_sids = Vec::new();
        if spec.allow_net {
            for s in ["S-1-15-3-1", "S-1-15-3-3"] {
                let w = wide(s.as_ref());
                let mut cap: *mut c_void = std::ptr::null_mut();
                // SAFETY: valid string; result owned by LocalSid.
                if unsafe { ConvertStringSidToSidW(w.as_ptr(), &mut cap) } == 0 {
                    return Err(os_err("capability SID"));
                }
                cap_sids.push(LocalSid(cap));
            }
        }
        let mut caps: Vec<SID_AND_ATTRIBUTES> = cap_sids
            .iter()
            .map(|s| SID_AND_ATTRIBUTES {
                Sid: s.0,
                Attributes: SE_GROUP_ENABLED,
            })
            .collect();
        let security = SECURITY_CAPABILITIES {
            AppContainerSid: sid.0,
            Capabilities: if caps.is_empty() {
                std::ptr::null_mut()
            } else {
                caps.as_mut_ptr()
            },
            CapabilityCount: caps.len() as u32,
            Reserved: 0,
        };

        // Environment: a private, writable TEMP inside the container's own folder.
        let mut env: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os().collect();
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            let temp: PathBuf = PathBuf::from(local)
                .join("Packages")
                .join(&name)
                .join("AC")
                .join("Temp");
            if std::fs::create_dir_all(&temp).is_ok() {
                env.retain(|(k, _)| {
                    !k.eq_ignore_ascii_case("TEMP") && !k.eq_ignore_ascii_case("TMP")
                });
                env.push(("TEMP".into(), temp.clone().into_os_string()));
                env.push(("TMP".into(), temp.into_os_string()));
            }
        }
        let mut env_block: Vec<u16> = Vec::new();
        for (k, v) in &env {
            env_block.extend(k.encode_wide());
            env_block.push(u16::from(b'='));
            env_block.extend(v.encode_wide());
            env_block.push(0);
        }
        env_block.push(0);

        // Pipes: the child gets one end of each; ours are not inheritable.
        let (child_in, our_in) = pipe()?;
        let (our_out, child_out) = pipe()?;
        no_inherit(&our_in);
        no_inherit(&our_out);
        let mut child_err: HANDLE = std::ptr::null_mut();
        // SAFETY: duplicating our own stderr handle as inheritable.
        unsafe {
            let err = GetStdHandle(STD_ERROR_HANDLE);
            if !err.is_null() && err as isize != -1 {
                DuplicateHandle(
                    GetCurrentProcess(),
                    err,
                    GetCurrentProcess(),
                    &mut child_err,
                    0,
                    1,
                    DUPLICATE_SAME_ACCESS,
                );
            }
        }
        let child_err = Owned(child_err);
        let mut inherit: Vec<HANDLE> = vec![child_in.0, child_out.0];
        if !child_err.0.is_null() {
            inherit.push(child_err.0);
        }

        // SAFETY: the attribute list, its values and every handle outlive CreateProcessW;
        // the list is deleted before its buffer is dropped.
        unsafe {
            let mut size = 0usize;
            InitializeProcThreadAttributeList(std::ptr::null_mut(), 2, 0, &mut size);
            let mut buf = vec![0u64; size.div_ceil(8)];
            let list: LPPROC_THREAD_ATTRIBUTE_LIST = buf.as_mut_ptr().cast();
            if InitializeProcThreadAttributeList(list, 2, 0, &mut size) == 0 {
                return Err(os_err("InitializeProcThreadAttributeList"));
            }
            let ok = UpdateProcThreadAttribute(
                list,
                0,
                ATTR_SECURITY_CAPABILITIES,
                (&raw const security).cast(),
                std::mem::size_of::<SECURITY_CAPABILITIES>(),
                std::ptr::null_mut(),
                std::ptr::null(),
            ) != 0
                && UpdateProcThreadAttribute(
                    list,
                    0,
                    ATTR_HANDLE_LIST,
                    inherit.as_ptr().cast(),
                    std::mem::size_of_val(inherit.as_slice()),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                ) != 0;
            if !ok {
                let e = os_err("UpdateProcThreadAttribute");
                DeleteProcThreadAttributeList(list);
                return Err(e);
            }

            let mut si: STARTUPINFOEXW = std::mem::zeroed();
            si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = child_in.0;
            si.StartupInfo.hStdOutput = child_out.0;
            si.StartupInfo.hStdError = child_err.0;
            si.lpAttributeList = list;
            let mut cmdline = wide(command_line(program, args).as_ref());
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let created = CreateProcessW(
                std::ptr::null(),
                cmdline.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
                env_block.as_ptr().cast(),
                std::ptr::null(),
                &si.StartupInfo,
                &mut pi,
            );
            let spawn_err = std::io::Error::last_os_error();
            DeleteProcThreadAttributeList(list);
            drop(buf);
            if created == 0 {
                return Err(format!(
                    "could not start `{}` in the sandbox: {spawn_err}",
                    program.display()
                ));
            }
            let process = Owned(pi.hProcess);
            let thread = Owned(pi.hThread);

            // Job first, then let it run: nothing it starts can escape the job.
            let job = Owned(CreateJobObjectW(std::ptr::null(), std::ptr::null()));
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let jobbed = !job.0.is_null()
                && SetInformationJobObject(
                    job.0,
                    JobObjectExtendedLimitInformation,
                    (&raw const info).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                ) != 0
                && AssignProcessToJobObject(job.0, process.0) != 0;
            if !jobbed {
                let e = os_err("job object");
                windows_sys::Win32::System::Threading::TerminateProcess(process.0, 1);
                return Err(e);
            }
            ResumeThread(thread.0);
            drop(thread);
            drop((child_in, child_out, child_err));

            let stdin = File::from_raw_handle(our_in.0 as RawHandle);
            let stdout = File::from_raw_handle(our_out.0 as RawHandle);
            std::mem::forget(our_in);
            std::mem::forget(our_out);
            drop(caps);
            Ok((
                Sandboxed {
                    process,
                    job,
                    exit: None,
                },
                stdin,
                stdout,
            ))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::quote;

        #[test]
        fn msvc_quoting() {
            assert_eq!(quote("plain"), "plain");
            assert_eq!(quote("two words"), "\"two words\"");
            assert_eq!(quote(""), "\"\"");
            assert_eq!(quote(r#"say "hi""#), r#""say \"hi\"""#);
            assert_eq!(quote(r"C:\dir with space\"), r#""C:\dir with space\\""#);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_wrapper_shares_net_only_when_allowed() {
        let spec = Spec {
            allow_read: vec![PathBuf::from("/srv/data")],
            allow_write: vec![],
            allow_net: false,
        };
        let a = linux_args(Path::new("/usr/bin/node"), &["server.js".into()], &spec);
        assert!(
            a.contains(&"--unshare-all".to_string()) && !a.contains(&"--share-net".to_string())
        );
        assert!(a
            .windows(3)
            .any(|w| w[0] == "--ro-bind" && w[1] == "/srv/data"));
        assert_eq!(
            a[a.len() - 2..],
            ["/usr/bin/node".to_string(), "server.js".to_string()]
        );
        let net = linux_args(
            Path::new("/usr/bin/node"),
            &[],
            &Spec {
                allow_net: true,
                ..Spec::default()
            },
        );
        assert!(net.contains(&"--share-net".to_string()));
    }

    #[test]
    fn macos_profile_denies_by_default() {
        let p = macos_profile(
            Path::new("/usr/local/bin/node"),
            &Spec {
                allow_write: vec![PathBuf::from("/work")],
                ..Spec::default()
            },
        );
        assert!(
            p.contains("(deny default)")
                && p.contains("(subpath \"/work\")")
                && !p.contains("network")
        );
    }
}
