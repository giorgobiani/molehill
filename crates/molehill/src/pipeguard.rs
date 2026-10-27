//! Before the app trusts the service pipe with credentials, it checks that a
//! SYSTEM process is on the other end, not another user who created the pipe
//! name first to impersonate the service.

use std::os::windows::io::RawHandle;

use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows::Win32::Security::{IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, WinLocalSystemSid};

/// Opening the pipe client with this quality of service lets the service read
/// the caller's identity (its SID) but not reuse the caller's token to reach
/// anything else. (`SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`.)
pub const QOS_FLAGS: u32 = 0x0011_0000;

/// Whether the owner of the pipe `handle` is the LocalSystem account, i.e. a
/// SYSTEM process created it. A pipe a standard user stood up to impersonate
/// the service is owned by that user, and fails this check.
pub fn server_is_system(handle: RawHandle) -> bool {
    let mut owner = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let rc = unsafe {
        GetSecurityInfo(HANDLE(handle as *mut _), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, Some(&mut owner), None, None, None, Some(&mut sd))
    };
    if rc.ok().is_err() || sd.0.is_null() {
        return false;
    }
    let is_system = !owner.is_invalid() && unsafe { IsWellKnownSid(owner, WinLocalSystemSid) }.as_bool();
    unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    is_system
}
