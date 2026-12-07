//! Access control for the pipe and the service's private directories.

use std::ffi::c_void;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use anyhow::{Context, Result, bail};
use windows::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_NOT_ALL_ASSIGNED, ERROR_PATH_NOT_FOUND, GetLastError, HANDLE, HLOCAL, LUID, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
    SetSecurityInfo,
};
use windows::Win32::Security::{
    ACL, AdjustTokenPrivileges, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
    IsWellKnownSid, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_PRIVILEGE_ENABLED, SECURITY_ATTRIBUTES,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_PRIVILEGES_ATTRIBUTES, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};
use windows::Win32::System::Pipes::ImpersonateNamedPipeClient;
use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{GetTokenInformation, RevertToSelf, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows::core::{BOOL, HSTRING, PCWSTR, PWSTR, w};

/// SYSTEM and Administrators: full control. Interactive (logged-on) users:
/// read and write, which is what talking to the service needs, but spelled
/// out as `FILE_GENERIC_READ | FILE_GENERIC_WRITE` minus
/// `FILE_CREATE_PIPE_INSTANCE` (0x12019b). `GW` would include that right (it
/// is `FILE_APPEND_DATA` for a pipe) and let any user add their own server
/// instance of the service's pipe, which shares its owner and so looks
/// genuine to the app. Nobody else.
fn pipe_descriptor() -> Result<usize> {
    static SD: OnceLock<usize> = OnceLock::new();
    if let Some(sd) = SD.get() {
        return Ok(*sd);
    }
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)"),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )?;
    }
    // Lives for the whole process; never freed.
    Ok(*SD.get_or_init(|| sd.0 as usize))
}

/// Security attributes for each pipe instance. The returned value must stay
/// alive until the pipe is created.
pub fn pipe_attributes() -> Result<SECURITY_ATTRIBUTES> {
    Ok(SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: pipe_descriptor()? as *mut c_void,
        bInheritHandle: false.into(),
    })
}

/// `C:\Windows\System32\<exe>`: the service runs as SYSTEM, so tools are
/// never looked up through PATH.
pub fn system32(exe: &str) -> std::path::PathBuf {
    std::env::var_os("SystemRoot").map(std::path::PathBuf::from).unwrap_or_else(|| "C:\\Windows".into()).join("System32").join(exe)
}

/// Variables to remove from the environment of the OpenConnect processes
/// the service starts; [`engine_env`] sets their replacements.
pub const ENGINE_ENV_REMOVE: &[&str] = &["LANGUAGE", "LC_MESSAGES", "LANG"];

/// Environment for the OpenConnect processes the service starts as SYSTEM
/// (the sign-in helper, the tunnel, the version probe). Their MinGW libraries
/// look for data under compiled-in paths without a drive letter
/// (`\usr\x86_64-w64-mingw32\sys-root\mingw\…`), which land in a `C:\usr` any
/// signed-in user may create. These point every such lookup somewhere only
/// administrators can write:
/// - `LC_ALL=C`: gettext keeps the built-in messages and opens no catalog.
/// - `GNUTLS_SYSTEM_PRIORITY_FILE`: a path in the admin-only OpenConnect
///   folder instead of `\usr\…\etc\gnutls\config` (absent means no system
///   policy, as now).
/// - `XML_CATALOG_FILES` empty: libxml2 loads no default catalog.
pub fn engine_env(openconnect_dir: &Path) -> [(&'static str, std::ffi::OsString); 3] {
    [
        ("LC_ALL", "C".into()),
        ("GNUTLS_SYSTEM_PRIORITY_FILE", openconnect_dir.join("gnutls-system-priority.conf").into_os_string()),
        ("XML_CATALOG_FILES", "".into()),
    ]
}

/// The SID string (e.g. `S-1-5-21-…`) of the user on the other end of a
/// connected named pipe, so the service can tell whose tunnel is whose.
///
/// Taken from the token Windows captured for the connection, by impersonating
/// the client (identification level is enough). `handle` is the raw pipe
/// handle as `isize`. **Run this on a dedicated thread** (`spawn_blocking`):
/// impersonation changes the identity of the calling thread until it is
/// reverted, which on an async worker would affect other tasks.
pub fn pipe_client_sid(handle: isize) -> Result<String> {
    unsafe { ImpersonateNamedPipeClient(HANDLE(handle as *mut c_void)) }.context("impersonating the pipe client")?;
    let result = (|| {
        let mut token = HANDLE::default();
        unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token) }.context("opening the client token")?;
        token_user_sid(&Handle(token))
    })();
    let _ = unsafe { RevertToSelf() };
    result
}

/// The SID string of the user process `pid` runs as.
#[cfg(test)]
fn process_user_sid(pid: u32) -> Result<String> {
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    let process = Handle(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }?);
    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) }?;
    token_user_sid(&Handle(token))
}

fn token_user_sid(token: &Handle) -> Result<String> {
    let mut len = 0u32;
    // First call sizes the buffer; it fails with ERROR_INSUFFICIENT_BUFFER.
    let _ = unsafe { GetTokenInformation(token.0, TokenUser, None, 0, &mut len) };
    if len == 0 {
        bail!("could not size the client token");
    }
    // u64 words, so the buffer is aligned for TOKEN_USER (it holds a pointer).
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    unsafe { GetTokenInformation(token.0, TokenUser, Some(buf.as_mut_ptr().cast()), len, &mut len) }
        .context("reading the client user")?;
    let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let mut raw = PWSTR::null();
    unsafe { ConvertSidToStringSidW(user.User.Sid, &mut raw) }.context("formatting the client SID")?;
    let sid = unsafe { raw.to_string() }.context("the client SID is not valid text");
    if !raw.is_null() {
        unsafe { LocalFree(Some(HLOCAL(raw.0 as _))) };
    }
    sid
}

/// Creates `dir` and restricts it to SYSTEM and Administrators. Used for the
/// generated configs, management passwords and downloaded installers.
///
/// `%ProgramData%` lets ordinary users create folders, so a user could create
/// ours before the service first runs. They would then own it, and an owner
/// can always rewrite the permissions; or they could plant a junction, so that
/// locking down or writing through it would hit the junction's target as
/// SYSTEM. Every level is therefore opened without following reparse points,
/// checked to be a real directory, and given SYSTEM as owner and a protected
/// DACL on that same handle. The Molehill root is locked first, so nothing
/// below it can be replaced later.
pub fn private_dir(dir: &Path) -> Result<()> {
    lock_dir(dir, false)
}

/// Like `private_dir`, but ordinary users may read it (the logs).
pub fn readable_dir(dir: &Path) -> Result<()> {
    lock_dir(dir, true)
}

/// SYSTEM owns it; SYSTEM and Administrators have full control, nothing is
/// inherited from above.
const PRIVATE_SDDL: PCWSTR = w!("O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
/// The same, plus read and traverse for Users (the logs).
const READABLE_SDDL: PCWSTR = w!("O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)");

fn lock_dir(dir: &Path, users_read: bool) -> Result<()> {
    let root = molehill_core::paths::service_dir();
    // A developer's override dir belongs to them; locking it to SYSTEM
    // would shut them out of their own folder.
    let dev = std::env::var_os("MOLEHILL_SERVICE_DIR").is_some();
    for (level, read) in [(root.as_path(), false), (dir, users_read)] {
        if dev {
            std::fs::create_dir_all(level)?;
            continue;
        }
        let sddl = if read { READABLE_SDDL } else { PRIVATE_SDDL };
        match owner_is_trusted(level).with_context(|| format!("checking {}", level.display()))? {
            Some(true) => {}
            // Someone else made it first (users may create folders in
            // ProgramData). Taking it over wouldn't revoke handles they
            // already hold or fix what they put inside, so start afresh.
            Some(false) => {
                let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                let name = level.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                let aside = level.with_file_name(format!("{name}.untrusted-{stamp}"));
                std::fs::rename(level, &aside).with_context(|| format!("moving aside {}, which someone else created", level.display()))?;
                tracing::warn!("{} was created by someone else; moved it to {}", level.display(), aside.display());
                create_locked(level, sddl)?;
            }
            None => create_locked(level, sddl)?,
        }
        secure(level, sddl).with_context(|| format!("securing {}", level.display()))?;
    }
    Ok(())
}

/// Creates `path` with its owner and DACL in place from the first instant,
/// so nobody else can get a handle to it in between. Fails if it exists.
fn create_locked(path: &Path, sddl: PCWSTR) -> Result<()> {
    let sd = Descriptor::from_sddl(sddl)?;
    let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0.0, bInheritHandle: false.into() };
    unsafe { CreateDirectoryW(&HSTRING::from(path.as_os_str()), Some(&sa)) }
        .with_context(|| format!("creating {}", path.display()))
}

/// Whether the existing `path` is owned by SYSTEM or Administrators (anything
/// the service or an installer made); `None` if it doesn't exist. A folder
/// whose DACL keeps the service from even reading its owner counts as
/// someone else's.
fn owner_is_trusted(path: &Path) -> Result<Option<bool>> {
    let _one = SECURING.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let _privileges = Privileges::enable(&[w!("SeRestorePrivilege"), w!("SeBackupPrivilege")]);
    let handle = unsafe {
        CreateFileW(
            &HSTRING::from(path.as_os_str()),
            READ_CONTROL.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    };
    let handle = match handle {
        Ok(h) => Handle(h),
        Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() || e.code() == ERROR_PATH_NOT_FOUND.to_hresult() => return Ok(None),
        Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => return Ok(Some(false)),
        Err(e) => return Err(e.into()),
    };
    let (mut owner, mut sd) = (PSID::default(), PSECURITY_DESCRIPTOR::default());
    unsafe { GetSecurityInfo(handle.0, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, Some(&mut owner), None, None, None, Some(&mut sd)) }.ok()?;
    let _sd = Descriptor(sd);
    let trusted = unsafe { IsWellKnownSid(owner, WinLocalSystemSid) }.as_bool() || unsafe { IsWellKnownSid(owner, WinBuiltinAdministratorsSid) }.as_bool();
    Ok(Some(trusted))
}

/// Token privileges are per process; one directory at a time.
static SECURING: Mutex<()> = Mutex::new(());

fn secure(path: &Path, sddl: PCWSTR) -> Result<()> {
    let _one = SECURING.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    // Restore + take-ownership let SYSTEM open a folder whose DACL shuts it
    // out, and make it the owner whoever owned it before.
    let _privileges = Privileges::enable(&[w!("SeRestorePrivilege"), w!("SeTakeOwnershipPrivilege")]);
    let handle = unsafe {
        CreateFileW(
            &HSTRING::from(path.as_os_str()),
            (READ_CONTROL | WRITE_DAC | WRITE_OWNER).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )?
    };
    let handle = Handle(handle);

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(handle.0, &mut info)? };
    let attrs = info.dwFileAttributes;
    if attrs & FILE_ATTRIBUTE_DIRECTORY.0 == 0 || attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        bail!("not a plain directory; refusing to use it");
    }

    let wanted = Descriptor::from_sddl(sddl)?;
    let (owner, dacl) = wanted.owner_and_dacl()?;
    let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    unsafe { SetSecurityInfo(handle.0, SE_FILE_OBJECT, info, Some(owner), None, Some(dacl), None) }.ok()?;

    // Read it back: only the owner matters for whether a user can get back in.
    let mut owner = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        GetSecurityInfo(handle.0, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, Some(&mut owner), None, None, None, Some(&mut sd))
    }
    .ok()?;
    let readback = Descriptor(sd);
    if !unsafe { IsWellKnownSid(owner, WinLocalSystemSid) }.as_bool() {
        bail!("the owner is still not SYSTEM");
    }
    drop(readback);
    Ok(())
}

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// A security descriptor allocated by Windows (freed with `LocalFree`).
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    fn from_sddl(sddl: PCWSTR) -> Result<Self> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &mut sd, None)? };
        Ok(Self(sd))
    }

    fn owner_and_dacl(&self) -> Result<(PSID, *const ACL)> {
        let (mut owner, mut defaulted) = (PSID::default(), BOOL::default());
        unsafe { GetSecurityDescriptorOwner(self.0, &mut owner, &mut defaulted)? };
        let (mut present, mut dacl) = (BOOL::default(), std::ptr::null_mut());
        unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut dacl, &mut defaulted)? };
        if owner.is_invalid() || !present.as_bool() || dacl.is_null() {
            bail!("the security descriptor has no owner or DACL");
        }
        Ok((owner, dacl))
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
        }
    }
}

/// Enables privileges for as long as it lives. Ones the token doesn't hold
/// (a developer running `molehill-service run` un-elevated) are skipped: the
/// open then succeeds only if the DACL allows it, which is fine for a folder
/// the caller owns.
struct Privileges {
    token: HANDLE,
    enabled: Vec<LUID>,
}

impl Privileges {
    fn enable(names: &[PCWSTR]) -> Self {
        let mut this = Self { token: HANDLE::default(), enabled: Vec::new() };
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut this.token) }.is_err() {
            return this;
        }
        for name in names {
            let mut luid = LUID::default();
            if unsafe { LookupPrivilegeValueW(PCWSTR::null(), *name, &mut luid) }.is_ok()
                && this.set(luid, SE_PRIVILEGE_ENABLED)
            {
                this.enabled.push(luid);
            }
        }
        this
    }

    fn set(&self, luid: LUID, attributes: TOKEN_PRIVILEGES_ATTRIBUTES) -> bool {
        let tp = TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: attributes }] };
        // Succeeds without assigning a privilege the token lacks; only
        // GetLastError says so.
        unsafe { AdjustTokenPrivileges(self.token, false, Some(&tp), 0, None, None) }.is_ok()
            && unsafe { GetLastError() } != ERROR_NOT_ALL_ASSIGNED
    }
}

impl Drop for Privileges {
    fn drop(&mut self) {
        for luid in &self.enabled {
            self.set(*luid, TOKEN_PRIVILEGES_ATTRIBUTES(0));
        }
        if !self.token.is_invalid() {
            let _ = unsafe { CloseHandle(self.token) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("molehill-sec-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn owner_is_system(path: &Path) -> bool {
        let handle = unsafe {
            CreateFileW(&HSTRING::from(path.as_os_str()), READ_CONTROL.0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, None, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, None)
        };
        let Ok(handle) = handle else { return false };
        let handle = Handle(handle);
        let (mut owner, mut sd) = (PSID::default(), PSECURITY_DESCRIPTOR::default());
        let ok = unsafe { GetSecurityInfo(handle.0, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, Some(&mut owner), None, None, None, Some(&mut sd)) }.is_ok();
        let _sd = Descriptor(sd);
        ok && unsafe { IsWellKnownSid(owner, WinLocalSystemSid) }.as_bool()
    }

    #[tokio::test]
    async fn identifies_the_user_on_a_real_pipe() {
        // A real pipe, connected and not yet read from: the state the service
        // is in when it identifies a new client.
        use std::os::windows::io::AsRawHandle;
        use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};
        let name = format!(r"\\.\pipe\molehill-test-{}", std::process::id());
        let server = ServerOptions::new().first_pipe_instance(true).create(&name).unwrap();
        let _client = ClientOptions::new().security_qos_flags(0x0011_0000).open(&name).unwrap();
        server.connect().await.unwrap();
        let raw = server.as_raw_handle() as isize;
        let sid = tokio::task::spawn_blocking(move || pipe_client_sid(raw)).await.unwrap().unwrap();
        assert!(sid.starts_with("S-1-5-"), "{sid}");
        assert_eq!(sid, process_user_sid(std::process::id()).unwrap());
    }

    #[test]
    fn engine_lookups_point_at_admin_only_places() {
        let dir = Path::new(r"C:\Program Files\OpenConnect");
        let env: std::collections::HashMap<_, _> = engine_env(dir).into_iter().collect();
        assert_eq!(env["LC_ALL"], "C");
        assert_eq!(env["XML_CATALOG_FILES"], "");
        let priority = Path::new(&env["GNUTLS_SYSTEM_PRIORITY_FILE"]);
        assert!(priority.starts_with(dir), "{}", priority.display());
        // Nothing may point at the driveless MinGW prefix.
        assert!(env.values().all(|v| !v.to_string_lossy().contains(r"\usr\")));
        assert!(ENGINE_ENV_REMOVE.iter().all(|r| !env.contains_key(r)));
    }

    #[test]
    fn descriptors_name_system_as_owner() {
        for sddl in [PRIVATE_SDDL, READABLE_SDDL] {
            let sd = Descriptor::from_sddl(sddl).unwrap();
            let (owner, _dacl) = sd.owner_and_dacl().unwrap();
            assert!(unsafe { IsWellKnownSid(owner, WinLocalSystemSid) }.as_bool());
        }
    }

    #[test]
    fn a_folder_someone_else_created_is_never_accepted_with_its_old_owner() {
        // The folder is owned by whoever runs the test, like a folder a
        // standard user created before the service's first start. secure()
        // must either make SYSTEM the owner (elevated runs, e.g. CI) or fail
        // (un-elevated runs); it must never report success otherwise.
        let dir = scratch("dir");
        std::fs::create_dir_all(&dir).unwrap();
        match secure(&dir, PRIVATE_SDDL) {
            Ok(()) => assert!(owner_is_system(&dir), "secure() succeeded but the owner isn't SYSTEM"),
            Err(_) => assert!(!owner_is_system(&dir)),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tells_trusted_folders_from_anyone_elses() {
        // Missing: None. Made by this (un-elevated) test: someone else's.
        let dir = scratch("owner");
        assert_eq!(owner_is_trusted(&dir).unwrap(), None);
        std::fs::create_dir_all(&dir).unwrap();
        let elevated = unsafe { windows::Win32::UI::Shell::IsUserAnAdmin() }.as_bool();
        assert_eq!(owner_is_trusted(&dir).unwrap(), Some(elevated));
        let _ = std::fs::remove_dir_all(&dir);
        // ProgramData itself is SYSTEM's.
        assert_eq!(owner_is_trusted(Path::new(r"C:\ProgramData")).unwrap(), Some(true));
    }

    #[test]
    fn refuses_anything_but_a_plain_directory() {
        let dir = scratch("file");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("not-a-dir");
        std::fs::write(&file, b"x").unwrap();
        let err = secure(&file, PRIVATE_SDDL).unwrap_err();
        assert!(format!("{err:#}").contains("not a plain directory"), "{err:#}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_a_junction() {
        // A junction standard users can create; locking it would hit its target.
        let dir = scratch("junction");
        let target = dir.join("target");
        let link = dir.join("link");
        std::fs::create_dir_all(&target).unwrap();
        let made = std::process::Command::new(system32("cmd.exe"))
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .stdout(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if made {
            let err = secure(&link, PRIVATE_SDDL).unwrap_err();
            assert!(format!("{err:#}").contains("not a plain directory"), "{err:#}");
            assert!(!owner_is_system(&target));
        }
        let _ = std::fs::remove_dir(&link);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
