//! Before the app trusts the service pipe with credentials, it checks that the
//! service created it, not another user who created the pipe name first to
//! impersonate the service.

use std::os::windows::io::RawHandle;

use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows::Win32::System::Pipes::GetNamedPipeServerSessionId;
use windows::Win32::Security::{
    IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};

/// Opening the pipe client with this quality of service lets the service read
/// the caller's identity (its SID) but not reuse the caller's token to reach
/// anything else. (`SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`.)
pub const QOS_FLAGS: u32 = 0x0011_0000;

/// Whether the pipe `handle` belongs to the service.
///
/// - Its owner is LocalSystem or Administrators. Objects LocalSystem creates
///   are owned by Administrators by default (the live pipe reads `O:BA`), and
///   a standard user can make neither the owner of a pipe they create, so a
///   pipe stood up first to impersonate the service fails this.
/// - The server end runs in session 0, where services run. An instance added
///   to the service's own pipe shares its owner, so the owner alone can't tell
///   it apart; the service's pipe DACL denies users that right, and this is
///   the second line: a user's process runs in their own session.
pub fn server_is_trusted(handle: RawHandle) -> bool {
    let mut session = u32::MAX;
    if unsafe { GetNamedPipeServerSessionId(HANDLE(handle as *mut _), &mut session) }.is_err() || session != 0 {
        return false;
    }
    let mut owner = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let rc = unsafe {
        GetSecurityInfo(HANDLE(handle as *mut _), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, Some(&mut owner), None, None, None, Some(&mut sd))
    };
    if rc.ok().is_err() || sd.0.is_null() {
        return false;
    }
    let trusted = !owner.is_invalid()
        && (unsafe { IsWellKnownSid(owner, WinLocalSystemSid) }.as_bool() || unsafe { IsWellKnownSid(owner, WinBuiltinAdministratorsSid) }.as_bool());
    unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    trusted
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::io::AsRawHandle;

    #[tokio::test]
    async fn a_pipe_made_by_a_standard_user_is_not_trusted() {
        // The test process creates the pipe, so its owner is this test's user.
        // Un-elevated, that is a standard user and the pipe must be refused.
        // Elevated (CI), the default owner is Administrators, which is trusted.
        use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};
        let name = format!(r"\\.\pipe\molehill-guard-test-{}", std::process::id());
        let _server = ServerOptions::new().first_pipe_instance(true).create(&name).unwrap();
        let client = ClientOptions::new().security_qos_flags(QOS_FLAGS).open(&name).unwrap();
        let elevated = unsafe { windows::Win32::UI::Shell::IsUserAnAdmin() }.as_bool();
        // A test run from a desktop is in a user session, so even elevated
        // its pipe isn't the service's; CI runners run in session 0.
        let mut session = u32::MAX;
        let _ = unsafe { windows::Win32::System::Pipes::GetNamedPipeClientSessionId(HANDLE(_server.as_raw_handle() as *mut _), &mut session) };
        assert_eq!(server_is_trusted(client.as_raw_handle()), elevated && session == 0);
    }
}
