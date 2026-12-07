//! The `oc-auth` sign-in helper's protocol (JSON lines), shared by its two
//! callers: the service, and the app, which runs the helper itself when the
//! sign-in needs the user's own client certificate (SYSTEM can't use
//! certificates from the user's store).
//!
//! The caller writes an [`AuthRequest`], then [`HelperAnswer`]s whenever the
//! helper sends a prompt; the helper writes [`HelperEvent`]s to stdout.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::ipc::FormField;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthRequest {
    /// OpenConnect's install directory (holds libopenconnect-5.dll).
    pub dir: PathBuf,
    pub protocol: String,
    pub server: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub group: Option<String>,
    pub pin: Option<String>,
    /// Fortinet / GlobalProtect: browser SSO (SAML) instead of the login form.
    #[serde(default)]
    pub sso: bool,
    /// The password is a GlobalProtect SAML cookie, not the user's password.
    #[serde(default)]
    pub saml_login: bool,
    /// Client certificate and its private key, as GnuTLS URLs such as
    /// `system:win:id=…;type=cert` (Windows certificate store).
    #[serde(default)]
    pub cert: Option<String>,
    #[serde(default)]
    pub key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthResult {
    pub cookie: String,
    pub connect_url: String,
    /// `--resolve host:ip` so the tunnel doesn't look the name up again.
    pub resolve: Option<String>,
    pub pin: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HelperEvent {
    Log { line: String },
    Form { banner: Option<String>, error: Option<String>, fields: Vec<FormField> },
    TrustCert { pin: String, reason: String },
    OpenUrl { url: String },
    /// The saved password was filled in and the server rejected it.
    PasswordRejected,
    Done(AuthResult),
    Failed { message: String },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HelperAnswer {
    Form { values: Vec<(String, String)> },
    Trust { accept: bool },
    /// GlobalProtect SSO: the `globalprotectcallback:` URL the browser opened.
    Callback { url: String },
    Cancel,
}

/// The private key URL that goes with a `system:win:…;type=cert` URL.
pub fn key_for_cert(cert: &str) -> String {
    cert.replace("type=cert", "type=privkey")
}

/// The OpenConnect protocols Molehill drives (`Protocol::openconnect_name`).
pub const PROTOCOLS: [&str; 3] = ["anyconnect", "fortinet", "gp"];

impl AuthResult {
    /// Every field ends up on the command line or stdin of `openconnect.exe`,
    /// which runs as LocalSystem, and the app may hand over a sign-in it did
    /// itself. Nothing here may read as an option, or as more than one line.
    pub fn validate(&self) -> Result<(), String> {
        if self.cookie.is_empty() || self.cookie.contains(['\r', '\n', '\0']) {
            return Err("the session cookie is malformed".into());
        }
        if !valid_connect_url(&self.connect_url) {
            return Err(format!("“{}” isn't an https:// server address", self.connect_url));
        }
        if let Some(r) = &self.resolve
            && !valid_resolve(r)
        {
            return Err(format!("“{r}” isn't a host:address pair"));
        }
        if let Some(p) = &self.pin
            && !valid_pin(p)
        {
            return Err(format!("“{p}” isn't a pin-sha256 certificate pin"));
        }
        Ok(())
    }
}

/// `https://host[:port][/path]` with nothing that could be taken for an option
/// or split into several arguments.
pub fn valid_connect_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else { return false };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    !host.is_empty() && !host.starts_with(['-', ':']) && url.chars().all(|c| c.is_ascii_graphic())
}

/// `name:address` as libopenconnect reports it; the address may be IPv6.
fn valid_resolve(r: &str) -> bool {
    let Some((name, addr)) = r.split_once(':') else { return false };
    let host_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
    !name.is_empty()
        && !name.starts_with('-')
        && name.chars().all(host_char)
        && !addr.is_empty()
        && !addr.starts_with('-')
        && addr.chars().all(|c| host_char(c) || matches!(c, ':' | '[' | ']'))
}

/// `pin-sha256:` followed by the base64 of a SHA-256 digest.
pub fn valid_pin(pin: &str) -> bool {
    let Some(b64) = pin.strip_prefix("pin-sha256:") else { return false };
    let body = b64.trim_end_matches('=');
    (43..=44).contains(&b64.len()) && body.len() == 43 && body.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN: &str = "pin-sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";

    fn result(connect_url: &str) -> AuthResult {
        AuthResult { cookie: "webvpn=abc".into(), connect_url: connect_url.into(), resolve: None, pin: Some(PIN.into()) }
    }

    #[test]
    fn accepts_what_the_helper_produces() {
        for url in ["https://vpn.example.com", "https://vpn.example.com:8443/", "https://10.0.0.1/remote/login?realm=x", "https://[2001:db8::1]:443/"] {
            assert!(result(url).validate().is_ok(), "{url}");
        }
        let mut r = result("https://vpn.example.com");
        r.resolve = Some("vpn.example.com:203.0.113.7".into());
        assert!(r.validate().is_ok());
        r.resolve = Some("vpn.example.com:2001:db8::7".into());
        assert!(r.validate().is_ok());
    }

    #[test]
    fn rejects_anything_that_could_read_as_an_option() {
        for url in ["--foo", "-x", "vpn.example.com", "http://vpn.example.com", "https://", "https://-x", "https://vpn.example.com/a b", "https://vpn\n.example.com"] {
            assert!(result(url).validate().is_err(), "{url:?}");
        }
        let mut r = result("https://vpn.example.com");
        r.resolve = Some("-x:1.2.3.4".into());
        assert!(r.validate().is_err());
        r.resolve = Some("vpn.example.com".into());
        assert!(r.validate().is_err());
        r.resolve = None;
        r.cookie = "a\nb".into();
        assert!(r.validate().is_err());
        r.cookie = "webvpn=abc".into();
        for pin in ["sha256:abc", "pin-sha256:", "pin-sha256:short=", "pin-sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU= --x"] {
            r.pin = Some(pin.into());
            assert!(r.validate().is_err(), "{pin}");
        }
    }

    #[test]
    fn pins_from_the_ui_and_libopenconnect_are_valid() {
        assert!(valid_pin(PIN));
        assert!(valid_pin("pin-sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"));
    }
}
