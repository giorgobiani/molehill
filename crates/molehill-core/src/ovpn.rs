//! `.ovpn` handling.
//!
//! The service runs openvpn.exe as LocalSystem, so a config is effectively
//! code running with full privileges. Two rules keep that safe:
//!
//! 1. [`import`] (runs as the user) inlines every file a config references,
//!    so the result is one self-contained text that never points at the disk.
//! 2. [`sanitize`] (runs in the service, and in the app for early feedback)
//!    accepts only the client options on a known allowlist, refuses anything
//!    that still references a path, inspects `<connection>` blocks with the
//!    same rules, and writes every accepted line back out from its parsed
//!    tokens, so openvpn.exe reads exactly what was checked.

use std::path::Path;

use anyhow::{Context, Result, bail};
use base64::Engine;

/// Directives whose (first) argument is a file we can inline as `<name>...</name>`.
const INLINE_TEXT: &[&str] = &[
    "ca", "cert", "key", "extra-certs", "dh", "tls-auth", "tls-crypt", "tls-crypt-v2", "secret",
    "crl-verify", "http-proxy-user-pass",
];

/// Client options a profile may use. Anything not here is refused rather than
/// passed to openvpn.exe as SYSTEM: an option a newer OpenVPN adds, a
/// server-only option, or one that runs a program, loads code, writes or reads
/// a file, or drives the certificate store (cryptoapicert, pkcs11, genkey, the
/// script hooks, log/status/writepid, management*, …) is simply absent, so it
/// never reaches the engine. The inline-content directives ([`INLINE_TEXT`] and
/// `pkcs12`), `auth-user-pass`/`askpass`, `http-proxy` and `socks-proxy` are
/// handled separately in [`sanitize`].
const ALLOWED: &[&str] = &[
    // Mode and device
    "client", "pull", "tls-client", "dev", "dev-type", "dev-node", "windows-driver", "disable-dco",
    // Transport and connection
    "proto", "remote", "remote-random", "remote-random-hostname", "port", "rport", "lport", "local",
    "nobind", "bind", "float", "explicit-exit-notify", "http-proxy", "http-proxy-option", "socks-proxy",
    // Timers and keepalive
    "resolv-retry", "connect-retry", "connect-retry-max", "connect-timeout", "server-poll-timeout",
    "hand-window", "tran-window", "ping", "ping-exit", "ping-restart", "ping-timer-rem", "keepalive",
    "inactive",
    // MTU and buffers
    "tun-mtu", "tun-mtu-extra", "tun-mtu-max", "link-mtu", "mssfix", "fragment", "mtu-disc", "mtu-test",
    "sndbuf", "rcvbuf", "txqueuelen", "tcp-queue-limit",
    // Persistence
    "persist-key", "persist-tun", "persist-remote-ip", "persist-local-ip",
    // Crypto and TLS (no file arguments)
    "cipher", "data-ciphers", "data-ciphers-fallback", "ncp-ciphers", "ncp-disable", "auth", "keysize",
    "tls-cipher", "tls-ciphersuites", "tls-version-min", "tls-version-max", "tls-groups",
    "tls-cert-profile", "ecdh-curve", "prng", "replay-window", "tls-timeout", "reneg-sec", "reneg-bytes",
    "reneg-pkts", "key-direction", "static-challenge", "remote-cert-tls", "remote-cert-ku",
    "remote-cert-eku", "verify-x509-name", "x509-username-field", "ns-cert-type",
    // Routing (OpenVPN applies these itself; the script hooks are not here)
    "route", "route-gateway", "route-metric", "route-delay", "route-nopull", "route-noexec",
    "redirect-gateway", "redirect-private", "pull-filter", "allow-pull-fqdn", "allow-recursive-routing",
    "ifconfig", "ifconfig-ipv6", "ifconfig-nowarn", "topology", "route-method", "route-ipv6", "tun-ipv6",
    // Windows DNS and adapter
    "dhcp-option", "dhcp-renew", "dhcp-release", "register-dns", "block-outside-dns", "tap-sleep",
    "ip-win32",
    // Compression
    "comp-lzo", "compress", "allow-compression", "comp-noadapt",
    // OpenVPN 2.6 client options
    "dns", "block-ipv6", "peer-fingerprint", "key-method",
    // Verbosity and misc (no side effects)
    "verb", "mute", "mute-replay-warnings", "suppress-timestamps", "nice", "fast-io", "push-peer-info",
    "remap-usr1",
    // Only tolerates options OpenVPN doesn't know; every option is still
    // checked against this list first, so nothing unknown gets through.
    "ignore-unknown-option",
];

/// Directives we drop silently because the service sets them itself, or
/// because they would wait for a console the service doesn't have.
const STRIPPED: &[&str] = &["script-security", "auth-retry", "auth-nocache", "askpass"];

/// OpenSSL providers that ship with OpenVPN, by name. `providers` also takes
/// a path to a module, which would load a DLL into the SYSTEM process.
const PROVIDERS: &[&str] = &["default", "legacy", "base", "fips"];

/// Longest line written for the engine. OpenVPN reads configs in 256-byte
/// pieces, so the rest of a longer line would be read as a line of its own.
const MAX_LINE: usize = 250;

/// `<tag>...</tag>` blocks whose contents are opaque data (a certificate, a
/// key, a base64 PKCS#12, certificate fingerprints), not directives. Their
/// lines are checked with [`is_opaque_content`] and written back trimmed.
fn is_opaque_tag(tag: &str) -> bool {
    INLINE_TEXT.contains(&tag) || matches!(tag, "pkcs12" | "peer-fingerprint")
}

/// Inline blocks that are dropped with their contents: credentials come from
/// the management interface, never from the profile.
fn is_dropped_tag(tag: &str) -> bool {
    tag == "auth-user-pass"
}

/// A line inside an opaque block (PEM, base64, hex, a fingerprint, a static
/// key's comments, the text dump some tools put above a certificate). It may
/// hold anything but a `<` or a control character: OpenVPN ends the block on
/// any line, or 256-byte piece of one, that *starts* with `</tag>`, so
/// without a `<` it can only end where Molehill ends it.
fn is_opaque_content(line: &str) -> bool {
    !line.chars().any(|c| c == '<' || (c.is_control() && c != '\t'))
}

/// Trims the whitespace OpenVPN trims (C `isspace`), and nothing else.
fn trim_ascii(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\x0b')
}

/// `setenv NAME value` only sets a variable for scripts, and none run
/// (`--script-security 1`). Access Server profiles rely on it
/// (`FORWARD_COMPATIBLE`, `PUSH_PEER_INFO`, …). `setenv opt <option …>` is
/// different: OpenVPN applies that option, so it must pass the allowlist.
fn setenv_problem(args: &[String]) -> Option<String> {
    let Some(var) = args.first() else { return Some("`setenv` needs a variable name".into()) };
    if var.eq_ignore_ascii_case("opt") {
        let option = args.get(1).map(|o| o.trim_start_matches("--").to_ascii_lowercase()).unwrap_or_default();
        // The proxy options are excluded: their credentials-file check runs
        // only on top-level lines.
        if !ALLOWED.contains(&option.as_str()) || matches!(option.as_str(), "http-proxy" | "socks-proxy") {
            return Some(format!("`setenv opt {option}` is not an allowed client option"));
        }
        return None;
    }
    if !var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Some(format!("`setenv {}` is not a valid variable name", var.escape_default()));
    }
    None
}

pub(crate) fn tokens(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote = None;
    let mut chars = line.chars().peekable();
    let mut has = false;
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), '\\') => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            (Some(_), c) => cur.push(c),
            // Like OpenVPN: an unquoted `#` or `;` starting a token starts a
            // comment that runs to the end of the line.
            (None, '#' | ';') if cur.is_empty() && !has => break,
            (None, '"' | '\'') => {
                quote = Some(c);
                has = true;
            }
            (None, c) if c.is_ascii_whitespace() || c == '\x0b' => {
                if has || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            (None, c) => cur.push(c),
        }
    }
    if has || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Re-emits a directive from its parsed tokens, so the engine reads exactly the
/// name and arguments [`sanitize`] checked, whatever quoting the input used.
fn render(name: &str, args: &[String]) -> String {
    let mut s = String::from(name);
    for a in args {
        s.push(' ');
        s.push_str(&quote_arg(a));
    }
    s
}

fn quote_arg(a: &str) -> String {
    let needs = a.is_empty() || a.chars().any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '#' | ';'));
    if !needs {
        return a.to_string();
    }
    let mut q = String::with_capacity(a.len() + 2);
    q.push('"');
    for c in a.chars() {
        if c == '"' || c == '\\' {
            q.push('\\');
        }
        q.push(c);
    }
    q.push('"');
    q
}

fn is_comment(line: &str) -> bool {
    let t = trim_ascii(line);
    t.is_empty() || t.starts_with('#') || t.starts_with(';')
}

/// Walks a config, calling `f` for each directive line outside opaque inline
/// blocks. Directive lines inside a `<connection>` block are handled too,
/// because OpenVPN parses them. `f` returns the replacement text for a line (or
/// `None` to keep it). An inline block with an unknown tag is an error.
fn rewrite(text: &str, mut f: impl FnMut(&str, &[String]) -> Result<Option<String>>) -> Result<String> {
    let mut out = String::with_capacity(text.len());
    // (tag, keep its contents)
    let mut opaque: Option<(String, bool)> = None;
    let mut in_connection = false;
    let push = |out: &mut String, line: &str| -> Result<()> {
        if line.lines().any(|l| l.len() > MAX_LINE) {
            bail!("a line is longer than {MAX_LINE} characters");
        }
        out.push_str(line);
        out.push('\n');
        Ok(())
    };
    for line in text.lines() {
        let trimmed = trim_ascii(line);
        // Inside a block, everything is written back canonically (trimmed),
        // so the engine and this parser agree on where it ends.
        if let Some((tag, keep)) = &opaque {
            if trimmed == format!("</{tag}>") {
                if *keep {
                    out.push_str(trimmed);
                    out.push('\n');
                }
                opaque = None;
            } else if !is_opaque_content(trimmed) {
                bail!("unexpected content in the <{tag}> block");
            } else if *keep {
                // Long base64 lines (a PKCS#12) are fine here: without a `<`,
                // no 256-byte piece of them can end the block.
                out.push_str(trimmed);
                out.push('\n');
            }
            continue;
        }
        if in_connection && trimmed == "</connection>" {
            in_connection = false;
            push(&mut out, trimmed)?;
            continue;
        }
        if trimmed.starts_with('<') && trimmed.ends_with('>') && !trimmed.starts_with("</") {
            let tag = &trimmed[1..trimmed.len() - 1];
            // OpenVPN's option names are lower case; so are its block tags.
            if tag == "connection" {
                if in_connection {
                    bail!("nested <connection> block");
                }
                in_connection = true;
            } else if is_opaque_tag(tag) {
                opaque = Some((tag.to_string(), true));
            } else if is_dropped_tag(tag) {
                opaque = Some((tag.to_string(), false));
                continue;
            } else {
                bail!("unknown inline block <{}>", tag.escape_default());
            }
            push(&mut out, trimmed)?;
            continue;
        }
        if trimmed.starts_with('<') {
            bail!("unexpected `{}`", trimmed.escape_default());
        }
        if is_comment(line) {
            // A long comment would split into a directive; a short one is kept.
            push(&mut out, if line.len() > MAX_LINE { "#" } else { line })?;
            continue;
        }
        let toks = tokens(trimmed);
        if toks.is_empty() {
            // Nothing but a trailing comment, e.g. ` ; note`.
            push(&mut out, "#")?;
            continue;
        }
        let name = toks[0].trim_start_matches("--").to_ascii_lowercase();
        match f(&name, &toks[1..])? {
            Some(replacement) => push(&mut out, &replacement)?,
            None => push(&mut out, line)?,
        }
    }
    if let Some((tag, _)) = opaque {
        bail!("inline block <{tag}> is never closed");
    }
    if in_connection {
        bail!("inline block <connection> is never closed");
    }
    Ok(out)
}

fn is_inline_arg(arg: Option<&String>) -> bool {
    matches!(arg.map(String::as_str), Some("[inline]"))
}

/// Reads an `.ovpn` file and inlines every file it references.
pub fn import(path: &Path) -> Result<String> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let base = path.parent().unwrap_or(Path::new("."));
    let resolve = |arg: &str| {
        let p = Path::new(arg);
        if p.is_absolute() { p.to_path_buf() } else { base.join(p) }
    };
    rewrite(&text, |name, args| {
        let first = args.first();
        if let Some(arg) = first.filter(|_| INLINE_TEXT.contains(&name) && !is_inline_arg(first)) {
            if name == "dh" && arg == "none" {
                return Ok(None);
            }
            if name == "crl-verify" && args.get(1).is_some_and(|a| a == "dir") {
                bail!("crl-verify with a directory is not supported, use a single CRL file");
            }
            let file = resolve(arg);
            let content = std::fs::read_to_string(&file)
                .with_context(|| format!("{name}: cannot read {}", file.display()))?;
            let mut s = format!("<{name}>\n{}\n</{name}>", content.trim_end());
            if matches!(name, "tls-auth" | "secret")
                && let Some(dir) = args.get(1) {
                    s.push_str(&format!("\nkey-direction {dir}"));
                }
            return Ok(Some(s));
        }
        if let Some(arg) = first.filter(|_| name == "pkcs12" && !is_inline_arg(first)) {
            let file = resolve(arg);
            let bytes = std::fs::read(&file).with_context(|| format!("pkcs12: cannot read {}", file.display()))?;
            let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
            // Wrapped like PEM, so no line comes near OpenVPN's line limit.
            let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap_or_default()).collect();
            return Ok(Some(format!("<pkcs12>\n{}\n</pkcs12>", lines.join("\n"))));
        }
        Ok(None)
    })
}

/// Validates a self-contained config and returns the text the service runs.
/// All problems are reported at once.
pub fn sanitize(text: &str) -> Result<String, Vec<String>> {
    let mut problems = Vec::new();
    let result = rewrite(text, |name, args| {
        // A clean option token; this catches an embedded NUL, a backslash
        // parsed as the directive name, and other tokenizer divergences.
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            problems.push(format!("`{}` is not a valid option name", name.escape_default()));
            return Ok(Some("# removed by Molehill: invalid option".to_string()));
        }
        if args.iter().any(|a| a.contains('\0')) {
            problems.push(format!("`{name}` has an embedded NUL"));
            return Ok(Some(format!("# removed by Molehill: {name}")));
        }
        if STRIPPED.contains(&name) {
            return Ok(Some(format!("# set by Molehill: {name}")));
        }
        // Inline-content directives: only the `[inline]` marker (or `dh none`)
        // is allowed; a file path must be re-imported first.
        if INLINE_TEXT.contains(&name) || name == "pkcs12" {
            let first = args.first();
            if first.is_some() && !(name == "dh" && first.map(String::as_str) == Some("none")) && !is_inline_arg(first) {
                problems.push(format!("`{name}` points at a file; re-import the profile so it gets inlined"));
            }
            return Ok(Some(render(name, args)));
        }
        if name == "setenv" {
            if let Some(p) = setenv_problem(args) {
                problems.push(p);
                return Ok(Some("# removed by Molehill: setenv".to_string()));
            }
            return Ok(Some(render(name, args)));
        }
        // Credentials come from the management interface, never from a file.
        if name == "auth-user-pass" {
            return Ok(Some(name.to_string()));
        }
        if name == "providers" {
            if args.is_empty() || !args.iter().all(|a| PROVIDERS.contains(&a.to_ascii_lowercase().as_str())) {
                problems.push(format!("`providers` may only name the built-in providers ({})", PROVIDERS.join(", ")));
                return Ok(Some("# removed by Molehill: providers".to_string()));
            }
            return Ok(Some(render(name, args)));
        }
        if name == "http-proxy" && args.len() > 2 && !matches!(args[2].as_str(), "auto" | "auto-nct" | "none") {
            problems.push("`http-proxy` with a credentials file is not supported".into());
        }
        if name == "socks-proxy" && args.len() > 2 {
            problems.push("`socks-proxy` with a credentials file is not supported".into());
        }
        if !ALLOWED.contains(&name) {
            problems.push(format!("`{name}` is not an allowed client option"));
            return Ok(Some(format!("# removed by Molehill: {name}")));
        }
        Ok(Some(render(name, args)))
    });
    match result {
        Ok(text) if problems.is_empty() => Ok(text),
        Ok(_) => Err(problems),
        Err(e) => Err(vec![e.to_string()]),
    }
}

/// Every directive of a config as (lower-case name, arguments), in order.
/// Inline blocks are skipped, the lines of `<connection>` blocks included.
pub fn directives(text: &str) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    let _ = rewrite(text, |name, args| {
        out.push((name.to_string(), args.to_vec()));
        Ok(None)
    });
    out
}

/// `host:port` of every `remote` line, for display.
pub fn remotes(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let _ = rewrite(text, |name, args| {
        if name == "remote"
            && let Some(host) = args.first() {
                out.push(match args.get(1) {
                    Some(port) => format!("{host}:{port}"),
                    None => host.clone(),
                });
            }
        Ok(None)
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_scripts_and_strips_cred_files() {
        let cfg = "client\nremote vpn.example.com 1194\nup evil.bat\nauth-user-pass creds.txt\n<ca>\nup inside-block-is-fine\n</ca>\n";
        let problems = sanitize(cfg).unwrap_err();
        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains("`up`"));

        let ok = sanitize("client\nauth-user-pass creds.txt\nscript-security 3\n").unwrap();
        assert!(ok.contains("\nauth-user-pass\n"));
        assert!(!ok.contains("script-security 3"));
    }

    #[test]
    fn rejects_file_references() {
        assert!(sanitize("ca ca.crt\n").is_err());
        assert!(sanitize("ca [inline]\n<ca>\nx\n</ca>\n").is_ok());
        assert!(sanitize("dh none\n").is_ok());
    }

    #[test]
    fn imports_and_inlines() {
        let dir = std::env::temp_dir().join(format!("molehill-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ca.crt"), "CERT\n").unwrap();
        std::fs::write(dir.join("ta.key"), "TA\n").unwrap();
        std::fs::write(dir.join("p.ovpn"), "client\nremote a.example 443\nca ca.crt\ntls-auth \"ta.key\" 1\n").unwrap();
        let out = import(&dir.join("p.ovpn")).unwrap();
        assert!(out.contains("<ca>\nCERT\n</ca>"));
        assert!(out.contains("<tls-auth>\nTA\n</tls-auth>\nkey-direction 1"));
        assert!(sanitize(&out).is_ok());
        assert_eq!(remotes(&out), vec!["a.example:443"]);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn allows_known_client_options_and_canonicalises() {
        // A quoted argument is re-emitted without the quotes, so the engine
        // reads the exact token that was checked (defeats #2, the tokenizer
        // differential).
        let out = sanitize("client\ndev tun\nproto udp\nremote vpn.example.com 1194\ncipher \"AES-256-GCM\"\nverb 3\n").unwrap();
        assert!(out.contains("cipher AES-256-GCM"));
        assert!(out.contains("remote vpn.example.com 1194"));
    }

    #[test]
    fn rejects_unknown_and_dangerous_options() {
        // #15 cryptoapicert, #4 genkey, plus server-only and newer options.
        for bad in ["cryptoapicert \"SUBJ:Foo\"\n", "genkey secret.key\n", "pkcs11-id x\n"] {
            assert!(sanitize(bad).is_err(), "{bad:?}");
        }
        assert!(sanitize("cryptoapicert \"SUBJ:Foo\"\n").unwrap_err().iter().any(|p| p.contains("cryptoapicert")));
        // Allowed, but it can't let anything through: Molehill checks every
        // option against its own list before OpenVPN sees it.
        assert!(sanitize("ignore-unknown-option up\nup evil.bat\n").is_err());
    }

    #[test]
    fn socks_and_http_proxy_credential_files_rejected() {
        // #4: the third argument names a file the engine would read as SYSTEM.
        assert!(sanitize("socks-proxy p.example 1080\n").is_ok());
        assert!(sanitize("socks-proxy p.example 1080 auth.txt\n").is_err());
        assert!(sanitize("http-proxy p.example 8080 auto\n").is_ok());
        assert!(sanitize("http-proxy p.example 8080 creds.txt\n").is_err());
    }

    #[test]
    fn connection_blocks_are_inspected() {
        // #3: directives inside <connection> get the same allowlist.
        assert!(sanitize("client\n<connection>\nremote a.example 443\n</connection>\n").is_ok());
        assert!(sanitize("client\n<connection>\nup evil.bat\n</connection>\n").is_err());
    }

    #[test]
    fn access_server_profiles_still_pass() {
        // The shape OpenVPN Access Server hands out, incl. its setenv lines
        // and OpenVPN 2.6 options.
        let cfg = "setenv FORWARD_COMPATIBLE 1\nclient\nserver-poll-timeout 4\nnobind\n\
                   remote vpn.example.com 1194 udp\ndev tun\ndev-type tun\nremote-cert-tls server\n\
                   tls-version-min 1.2\nreneg-sec 604800\nverb 3\nauth-user-pass\n\
                   setenv PUSH_PEER_INFO\nsetenv opt block-outside-dns\nblock-ipv6\n\
                   dns search-domains example.com\nkey-method 2\n\
                   <ca>\nX\n</ca>\n<peer-fingerprint>\nAB:CD\n</peer-fingerprint>\n<tls-crypt>\nK\n</tls-crypt>\n";
        let out = sanitize(cfg).unwrap();
        assert!(out.contains("setenv FORWARD_COMPATIBLE 1"));
        assert!(out.contains("setenv opt block-outside-dns"));
    }

    #[test]
    fn setenv_opt_cannot_smuggle_options() {
        // `setenv opt X` applies X, so X must pass the allowlist too.
        for bad in ["setenv opt up evil.bat\n", "setenv opt cryptoapicert x\n", "setenv opt socks-proxy p 1080 auth.txt\n", "setenv opt\n", "setenv\n", "setenv \"A B\" 1\n"] {
            assert!(sanitize(bad).is_err(), "{bad:?}");
        }
        assert!(sanitize("setenv UV_ID abc\n").is_ok());
    }

    #[test]
    fn inline_directive_without_argument_is_not_a_file_reference() {
        // Unchanged from before: only a file argument is a problem.
        assert!(sanitize("tls-auth\n<tls-auth>\nK\n</tls-auth>\n").is_ok());
    }

    #[test]
    fn rejects_tokenizer_tricks() {
        // #2: a leading backslash makes the directive name `\`, not an option.
        assert!(sanitize("\\ up evil\n").is_err());
        // An embedded NUL in an argument.
        assert!(sanitize("remote host\0evil 443\n").is_err());
        // An unknown inline-block tag is refused rather than passed through.
        assert!(sanitize("<script>\nx\n</script>\n").is_err());
    }

    /// Each of these ends the `<ca>` block early for OpenVPN (it closes on a
    /// case-sensitive *prefix*, in 256-byte pieces, after ASCII whitespace)
    /// but not for a stricter parser, smuggling the lines after it in.
    #[test]
    fn inline_blocks_cannot_be_closed_early() {
        let smuggled = "log C:\\Windows\\System32\\x.txt\n";
        let tricks = [
            format!("<ca>\nAAAA\n</ca>x\n{smuggled}<cert>\n</CA>\n<cert>\nBBBB\n</cert>\n"),
            format!("<ca>\n{}</ca>\n{smuggled}</ca>\n", "A".repeat(255)),
            format!("<ca>\nAAAA\n\u{a0}</ca>\n{smuggled}</ca>\n"),
            format!("<CA>\nAAAA\n</CA>\n{smuggled}"),
        ];
        for cfg in tricks {
            assert!(sanitize(&cfg).is_err(), "accepted:\n{cfg}");
        }
    }

    #[test]
    fn inline_blocks_are_rewritten_canonically() {
        let out = sanitize("client\n  <ca>  \n  -----BEGIN CERTIFICATE-----\n  QUJD\n  -----END CERTIFICATE-----\n  </ca>\n").unwrap();
        assert!(out.contains("\n<ca>\n-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n</ca>\n"), "{out}");
        // A static key's comments and an openssl text dump are fine.
        assert!(sanitize("<tls-auth>\n#\n# 2048 bit OpenVPN static key\n#\nabcdef\n</tls-auth>\n").is_ok());
        assert!(sanitize("<cert>\nsubject=CN = shota@example.com, O = Let's Encrypt\nQUJD\n</cert>\n").is_ok());
    }

    #[test]
    fn long_lines_cannot_split_into_directives() {
        // OpenVPN would read the part after 255 bytes as its own line.
        let comment = format!("#{}\n", "A".repeat(300));
        assert!(!sanitize(&comment).unwrap().contains('A'));
        assert!(sanitize(&format!("verify-x509-name {} name\n", "a".repeat(300))).is_err());
    }

    #[test]
    fn trailing_comments_are_comments() {
        assert_eq!(sanitize("verb 3 # chatty\n").unwrap(), "verb 3\n");
        assert_eq!(sanitize("verb 3 ; chatty\n").unwrap(), "verb 3\n");
        // Quoted, it is an argument.
        assert!(sanitize("verify-x509-name \"a#b\" name\n").unwrap().contains("\"a#b\""));
    }

    #[test]
    fn common_harmless_options_pass() {
        let out = sanitize("providers legacy default\nremap-usr1 SIGHUP\nignore-unknown-option foo\naskpass\n").unwrap();
        assert!(out.contains("providers legacy default"));
        assert!(!out.lines().any(|l| l == "askpass"));
        assert!(sanitize("providers C:\\Users\\Public\\evil\n").is_err());
        // Inline credentials are dropped, not passed to the engine.
        let out = sanitize("auth-user-pass\n<auth-user-pass>\nme\nsecret\n</auth-user-pass>\n").unwrap();
        assert!(!out.contains("secret"), "{out}");
    }

    #[test]
    fn imported_pkcs12_is_wrapped() {
        let dir = std::env::temp_dir().join(format!("molehill-p12-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("me.p12"), vec![7u8; 3000]).unwrap();
        std::fs::write(dir.join("me.ovpn"), "client\npkcs12 me.p12\n").unwrap();
        let text = import(&dir.join("me.ovpn")).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(text.lines().all(|l| l.len() <= 64 || !l.starts_with('B')), "{text}");
        assert!(sanitize(&text).is_ok());
    }
}
