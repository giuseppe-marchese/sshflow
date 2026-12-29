//! Interpretation of the arguments passed to `sshflow scp` and
//! `sshflow sftp`.
//!
//! Both tools mix options (some taking values, possibly bundled like
//! `-rP2222`) with operands, and accept remote destinations as
//! `[user@]host:path` (or a URI form). Here we only need to extract the
//! distinct remote destinations and any connection-affecting options;
//! the original argument vector is still passed through unchanged.

use sshflow_core::{HostTarget, Result, SshFlowError};

#[derive(Debug, Default)]
pub struct TransferInvocation {
    /// Distinct remote destinations referenced by the operands, in order
    /// of first appearance.
    pub remote_targets: Vec<HostTarget>,
    /// True if a connection-affecting option the daemon's master does not
    /// reproduce is present. In that case we run the tool directly instead
    /// of pointing it at a master created with different settings.
    pub has_custom_connection_options: bool,
    /// True if batch mode was requested (`scp -B`, `sftp -b`), which must
    /// not fall back to an interactive password/host-key prompt.
    pub noninteractive: bool,
}

impl TransferInvocation {
    pub fn single_remote(&self) -> Option<&HostTarget> {
        if self.remote_targets.len() == 1 {
            self.remote_targets.first()
        } else {
            None
        }
    }
}

/// Analyze `scp` arguments. Remote operands carry `:` (or `scp://`).
pub fn analyze_scp(args: &[String]) -> Result<TransferInvocation> {
    let parsed = parse_args(
        args,
        option_takes_value_scp,
        option_affects_scp,
        option_noninteractive_scp,
    )?;
    let mut invocation = TransferInvocation {
        remote_targets: Vec::new(),
        has_custom_connection_options: parsed.has_custom_connection_options,
        noninteractive: parsed.noninteractive,
    };

    for operand in &parsed.operands {
        if let Some(target) = parse_scp_operand(operand, parsed.port)? {
            push_unique(&mut invocation.remote_targets, target);
        }
    }

    Ok(invocation)
}

/// Analyze `sftp` arguments. Its single destination is always remote, so
/// `sftp user@host` (without a `:path`) is valid too. A second operand is
/// an optional local download path, not another destination.
pub fn analyze_sftp(args: &[String]) -> Result<TransferInvocation> {
    let parsed = parse_args(
        args,
        option_takes_value_sftp,
        option_affects_sftp,
        option_noninteractive_sftp,
    )?;
    let mut invocation = TransferInvocation {
        remote_targets: Vec::new(),
        has_custom_connection_options: parsed.has_custom_connection_options,
        noninteractive: parsed.noninteractive,
    };

    // `sftp destination [local-path]`; a local download operand must not
    // be mistaken for a second remote target.
    if let Some(destination) = parsed.operands.first() {
        if parsed.operands.len() <= 2 {
            let target = parse_sftp_destination(destination, parsed.port)?;
            push_unique(&mut invocation.remote_targets, target);
        }
    }

    Ok(invocation)
}

fn push_unique(targets: &mut Vec<HostTarget>, target: HostTarget) {
    if !targets
        .iter()
        .any(|existing| existing.key() == target.key())
    {
        targets.push(target);
    }
}

struct ParsedArgs {
    port: Option<u16>,
    operands: Vec<String>,
    has_custom_connection_options: bool,
    noninteractive: bool,
}

/// Options defined by OpenSSH's `scp` that consume the following word
/// (or the remainder of a bundled short-option word).
fn option_takes_value_scp(c: char) -> bool {
    matches!(c, 'c' | 'D' | 'F' | 'i' | 'J' | 'l' | 'o' | 'P' | 'S' | 'X')
}

/// Options defined by OpenSSH's `sftp` that consume a value.
fn option_takes_value_sftp(c: char) -> bool {
    matches!(
        c,
        'B' | 'b' | 'c' | 'D' | 'F' | 'i' | 'J' | 'l' | 'o' | 'P' | 'R' | 'S' | 's' | 'X'
    )
}

/// Options that alter how `ssh` establishes the underlying connection.
/// The daemon's master is created from the target alone, without these
/// options, so silently pointing the tool at it could use the wrong key,
/// route, or ssh binary.
fn option_affects_scp(c: char) -> bool {
    // `-A` forwards ssh-agent; the multiplexed session would inherit the
    // master's (default off) forwarding setting.
    matches!(
        c,
        '4' | '6' | 'A' | 'c' | 'C' | 'D' | 'F' | 'i' | 'J' | 'o' | 'S'
    )
}

fn option_affects_sftp(c: char) -> bool {
    // `-A` (agent forwarding) is also connection-level; the multiplexed
    // session would inherit the master's forwarding setting.
    matches!(
        c,
        '4' | '6' | 'A' | 'c' | 'C' | 'D' | 'F' | 'i' | 'J' | 'o' | 'S'
    )
}

fn option_noninteractive_scp(c: char) -> bool {
    c == 'B'
}

fn option_noninteractive_sftp(c: char) -> bool {
    c == 'b'
}

fn parse_args(
    args: &[String],
    takes_value: fn(char) -> bool,
    affects_connection: fn(char) -> bool,
    sets_noninteractive: fn(char) -> bool,
) -> Result<ParsedArgs> {
    let mut parsed = ParsedArgs {
        port: None,
        operands: Vec::new(),
        has_custom_connection_options: false,
        noninteractive: false,
    };
    let mut i = 0;
    let mut end_of_options = false;

    while i < args.len() {
        let arg = &args[i];

        if end_of_options || arg == "-" || !arg.starts_with('-') {
            parsed.operands.push(arg.clone());
            i += 1;
            continue;
        }
        if arg == "--" {
            end_of_options = true;
            i += 1;
            continue;
        }

        // Parse a short-option word such as `-r`, `-rP2222`, or `-P 2222`.
        let bytes = arg.as_bytes();
        let mut j = 1;
        let mut consumed_next = false;
        while j < bytes.len() {
            let c = bytes[j] as char;
            if affects_connection(c) {
                parsed.has_custom_connection_options = true;
            }
            if sets_noninteractive(c) {
                parsed.noninteractive = true;
            }
            if takes_value(c) {
                let value = if j + 1 < bytes.len() {
                    arg[j + 1..].to_string()
                } else if i + 1 < args.len() {
                    consumed_next = true;
                    args[i + 1].clone()
                } else {
                    break;
                };
                if c == 'P' {
                    if let Ok(port) = value.parse::<u16>() {
                        parsed.port = Some(port);
                    }
                }
                break;
            }
            j += 1;
        }

        i += 1;
        if consumed_next {
            i += 1;
        }
    }

    Ok(parsed)
}

/// Find the `:` that separates host from path in a legacy transfer
/// operand. A `/` before the colon (outside IPv6 brackets) makes the
/// operand local, matching `scp`'s own `colon()` heuristic; `./foo:bar`
/// is therefore local, while `foo:bar` is remote.
fn remote_colon(arg: &str) -> Option<usize> {
    let mut in_brackets = false;
    for (i, ch) in arg.char_indices() {
        match ch {
            '[' => in_brackets = true,
            ']' => in_brackets = false,
            ':' if !in_brackets => return Some(i),
            '/' if !in_brackets => return None,
            _ => {}
        }
    }
    None
}

fn parse_scp_operand(arg: &str, default_port: Option<u16>) -> Result<Option<HostTarget>> {
    if let Some(rest) = arg.strip_prefix("scp://") {
        return parse_transfer_uri("scp", rest, default_port).map(Some);
    }

    let Some(colon) = remote_colon(arg) else {
        return Ok(None);
    };
    parse_host_target(&arg[..colon], arg, default_port).map(Some)
}

fn parse_sftp_destination(arg: &str, default_port: Option<u16>) -> Result<HostTarget> {
    if let Some(rest) = arg.strip_prefix("sftp://") {
        return parse_transfer_uri("sftp", rest, default_port);
    }

    // Unlike scp, sftp has no local operands: the destination is remote
    // even when it has no `:path` suffix (`sftp user@host`).
    let target_part = match remote_colon(arg) {
        Some(colon) => &arg[..colon],
        None => arg,
    };
    parse_host_target(target_part, arg, default_port)
}

fn parse_host_target(
    target_part: &str,
    original: &str,
    default_port: Option<u16>,
) -> Result<HostTarget> {
    if target_part.is_empty() {
        return Err(SshFlowError::InvalidTarget(
            original.to_string(),
            "empty host",
        ));
    }
    let mut target = HostTarget::parse(target_part)?;
    if target.port.is_none() {
        target.port = default_port;
    }
    Ok(target)
}

/// Parse `<scheme>://[user@]host[:port][/path]`.
fn parse_transfer_uri(scheme: &str, rest: &str, default_port: Option<u16>) -> Result<HostTarget> {
    let display = format!("{scheme}://{rest}");
    let invalid = || SshFlowError::InvalidTarget(display.clone(), "invalid URI");
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err(SshFlowError::InvalidTarget(display, "empty host"));
    }

    let (user, host_port) = match authority.split_once('@') {
        Some((raw_user, h)) => {
            // OpenSSH allows `user;connection-params@host` in URIs (the
            // params are ignored) and percent-decodes the username.
            let raw_user = raw_user.split(';').next().unwrap_or(raw_user);
            if raw_user.is_empty() {
                return Err(SshFlowError::InvalidTarget(
                    display,
                    "empty user before '@'",
                ));
            }
            let user = percent_decode(raw_user).ok_or_else(invalid)?;
            if user.is_empty() {
                return Err(SshFlowError::InvalidTarget(
                    display,
                    "empty user before '@'",
                ));
            }
            if user.starts_with('-') {
                return Err(SshFlowError::InvalidTarget(
                    display,
                    "user must not start with '-'",
                ));
            }
            (Some(user), h)
        }
        None => (None, authority),
    };

    let (host, uri_port) = if let Some(stripped) = host_port.strip_prefix('[') {
        match stripped.split_once(']') {
            Some((h, tail)) if tail.is_empty() => (h, None),
            Some((h, tail)) => {
                let p = tail.strip_prefix(':').ok_or_else(invalid)?;
                let port = p.parse::<u16>().map_err(|_| invalid())?;
                (h, Some(port))
            }
            None => return Err(invalid()),
        }
    } else {
        match host_port.rsplit_once(':') {
            Some((h, p)) => {
                if h.is_empty() || p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
                    return Err(invalid());
                }
                let port = p.parse::<u16>().map_err(|_| invalid())?;
                (h, Some(port))
            }
            None => (host_port, None),
        }
    };

    if host.is_empty() {
        return Err(invalid());
    }
    if host.starts_with('-') {
        return Err(SshFlowError::InvalidTarget(
            display,
            "host must not start with '-'",
        ));
    }

    Ok(HostTarget {
        user,
        host: host.to_string(),
        port: uri_port.or(default_port),
    })
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_value(bytes[i + 1])?;
            let lo = hex_value(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn scp_ignores_local_operands() {
        let inv = analyze_scp(&args(&["-r", "./src", "dest"])).unwrap();
        assert!(inv.remote_targets.is_empty());
        assert!(!inv.has_custom_connection_options);
    }

    #[test]
    fn scp_extracts_remote_upload_target() {
        let inv = analyze_scp(&args(&["-r", "deploy@prod-01:/srv/app", "."])).unwrap();
        let target = inv.single_remote().unwrap();
        assert_eq!(target.user.as_deref(), Some("deploy"));
        assert_eq!(target.host, "prod-01");
        assert_eq!(target.port, None);
    }

    #[test]
    fn scp_extracts_remote_download_target_with_port() {
        let inv = analyze_scp(&args(&["-P", "2222", "prod-01:file.txt", "."])).unwrap();
        let target = inv.single_remote().unwrap();
        assert_eq!(target.host, "prod-01");
        assert_eq!(target.port, Some(2222));
        assert!(!inv.has_custom_connection_options);
    }

    #[test]
    fn scp_handles_bundled_short_options() {
        let inv = analyze_scp(&args(&["-rP2222", "prod-01:file.txt", "."])).unwrap();
        let target = inv.single_remote().unwrap();
        assert_eq!(target.port, Some(2222));
    }

    #[test]
    fn scp_deduplicates_same_host_for_multiple_operands() {
        let inv = analyze_scp(&args(&["deploy@host:a", "deploy@host:b", "."])).unwrap();
        assert_eq!(inv.remote_targets.len(), 1);
        assert!(inv.single_remote().is_some());
    }

    #[test]
    fn scp_detects_multiple_distinct_remote_hosts() {
        let inv = analyze_scp(&args(&["host1:a", "host2:b"])).unwrap();
        assert_eq!(inv.remote_targets.len(), 2);
        assert!(inv.single_remote().is_none());
    }

    #[test]
    fn scp_parses_ipv6_remote_operand() {
        let inv = analyze_scp(&args(&["[::1]:file", "."])).unwrap();
        let target = inv.single_remote().unwrap();
        assert_eq!(target.host, "::1");
    }

    #[test]
    fn scp_parses_scp_uri() {
        let inv = analyze_scp(&args(&["scp://deploy@prod-01:2200/srv/file", "."])).unwrap();
        let target = inv.single_remote().unwrap();
        assert_eq!(target.user.as_deref(), Some("deploy"));
        assert_eq!(target.host, "prod-01");
        assert_eq!(target.port, Some(2200));
    }

    #[test]
    fn scp_treats_slash_before_colon_as_local() {
        let inv = analyze_scp(&args(&["./dir/file:name", "host:"])).unwrap();
        assert_eq!(inv.remote_targets.len(), 1);
        assert_eq!(inv.remote_targets[0].host, "host");
    }

    #[test]
    fn scp_flags_custom_connection_options() {
        let inv = analyze_scp(&args(&["-i", "id_ed25519", "host:file", "."])).unwrap();
        assert!(inv.has_custom_connection_options);
        assert_eq!(inv.single_remote().unwrap().host, "host");
    }

    #[test]
    fn scp_option_values_are_not_operands() {
        let inv = analyze_scp(&args(&["-o", "ProxyJump=bastion:2222", "host:file", "."])).unwrap();
        assert_eq!(inv.remote_targets.len(), 1);
        assert_eq!(inv.remote_targets[0].host, "host");
    }

    #[test]
    fn scp_supports_end_of_options_marker() {
        let inv = analyze_scp(&args(&["--", "host:file", "."])).unwrap();
        assert_eq!(inv.remote_targets.len(), 1);
    }

    #[test]
    fn scp_consumes_x_option_value_without_disabling_reuse() {
        let inv = analyze_scp(&args(&["-X", "buffer=65536", "prod-01:file.txt", "."])).unwrap();
        assert_eq!(inv.single_remote().unwrap().host, "prod-01");
        assert!(!inv.has_custom_connection_options);
    }

    #[test]
    fn scp_flags_agent_forwarding_as_custom() {
        let inv = analyze_scp(&args(&["-A", "host:file", "."])).unwrap();
        assert!(inv.has_custom_connection_options);
        assert_eq!(inv.single_remote().unwrap().host, "host");
    }

    #[test]
    fn scp_batch_mode_is_noninteractive() {
        let inv = analyze_scp(&args(&["-B", "host:file", "."])).unwrap();
        assert!(inv.noninteractive);
        assert!(!inv.has_custom_connection_options);
    }

    #[test]
    fn uri_username_is_percent_decoded() {
        let inv = analyze_scp(&args(&["scp://deploy%2Duser@prod-01/file", "."])).unwrap();
        let target = inv.single_remote().unwrap();
        assert_eq!(target.user.as_deref(), Some("deploy-user"));
        assert_eq!(target.host, "prod-01");
    }

    #[test]
    fn uri_username_ignores_connection_params_and_decodes_escapes() {
        let inv = analyze_sftp(&args(&["sftp://alice%20smith;foo=bar@prod-01"])).unwrap();
        let target = inv.single_remote().unwrap();
        assert_eq!(target.user.as_deref(), Some("alice smith"));
        assert_eq!(target.host, "prod-01");
    }

    #[test]
    fn uri_decoded_leading_dash_username_is_rejected() {
        assert!(analyze_scp(&args(&["scp://%2Duser@prod-01/file", "."])).is_err());
    }

    #[test]
    fn uri_with_invalid_port_or_escape_is_rejected() {
        assert!(analyze_scp(&args(&["scp://host:notaport/file", "."])).is_err());
        assert!(analyze_scp(&args(&["scp://user%ZZ@host/file", "."])).is_err());
    }

    #[test]
    fn sftp_parses_plain_host_destination() {
        let inv = analyze_sftp(&args(&["deploy@prod-01"])).unwrap();
        let target = inv.single_remote().unwrap();
        assert_eq!(target.user.as_deref(), Some("deploy"));
        assert_eq!(target.host, "prod-01");
        assert!(!inv.has_custom_connection_options);
    }

    #[test]
    fn sftp_parses_host_with_path_and_port() {
        let inv = analyze_sftp(&args(&["-P", "2222", "prod-01:/srv/data"])).unwrap();
        let target = inv.single_remote().unwrap();
        assert_eq!(target.host, "prod-01");
        assert_eq!(target.port, Some(2222));
    }

    #[test]
    fn sftp_parses_uri() {
        let inv = analyze_sftp(&args(&["sftp://deploy@prod-01:2200/srv/data"])).unwrap();
        let target = inv.single_remote().unwrap();
        assert_eq!(target.user.as_deref(), Some("deploy"));
        assert_eq!(target.host, "prod-01");
        assert_eq!(target.port, Some(2200));
    }

    #[test]
    fn sftp_parses_ipv6_destination() {
        let inv = analyze_sftp(&args(&["[::1]"])).unwrap();
        assert_eq!(inv.single_remote().unwrap().host, "::1");
    }

    #[test]
    fn sftp_option_values_are_not_destinations() {
        let inv = analyze_sftp(&args(&["-b", "batch.txt", "-o", "Port=2222", "host"])).unwrap();
        assert_eq!(inv.single_remote().unwrap().host, "host");
        assert!(inv.has_custom_connection_options);
    }

    #[test]
    fn sftp_flags_custom_connection_options() {
        let inv = analyze_sftp(&args(&["-A", "host"])).unwrap();
        assert!(inv.has_custom_connection_options);
        assert_eq!(inv.single_remote().unwrap().host, "host");
    }

    #[test]
    fn sftp_ignores_local_download_operand() {
        let inv = analyze_sftp(&args(&["host:/remote/file", "./local-file"])).unwrap();
        assert_eq!(inv.remote_targets.len(), 1);
        assert_eq!(inv.remote_targets[0].host, "host");
    }

    #[test]
    fn sftp_consumes_x_option_value_without_disabling_reuse() {
        let inv = analyze_sftp(&args(&["-X", "nrequests=8", "host"])).unwrap();
        assert_eq!(inv.single_remote().unwrap().host, "host");
        assert!(!inv.has_custom_connection_options);
    }

    #[test]
    fn sftp_batch_file_is_noninteractive() {
        let inv = analyze_sftp(&args(&["-b", "commands.txt", "host"])).unwrap();
        assert!(inv.noninteractive);
        assert_eq!(inv.single_remote().unwrap().host, "host");
    }
}
