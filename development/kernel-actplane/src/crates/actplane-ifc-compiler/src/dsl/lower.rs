// SPDX-License-Identifier: MIT
// Copyright (c) 2026 eunomia-bpf org.
//! Lower a parsed Policy to the kernel ABI (struct taint_config, see
//! bpf/taint.h): assign label/gate bits, compile boolean exprs to req/forbid
//! masks (via DNF), and lower globs to the kernel's exact/prefix/suffix/any
//! match kinds.

use super::ast::*;
use std::collections::{BTreeSet, HashMap};
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};

// must match bpf/taint.h
const PAT: usize = 128;
const ARG: usize = 24;
// Must match bpf/taint.h MAX_TAINT_* exactly (ABI). Sized for 100+ rules/policy.
const MAX_UPDATES: usize = 320;
const MAX_RULES: usize = 128;
const MAX_GATES: usize = 64;
const MAX_INVALS: usize = 64;
const MAX_KERNEL_TARGET_SET: usize = 32;
const MAX_TARGET_SET_EXEC_IDENTITY_BYTES: usize = 31;

const M_EXACT: u8 = 0;
const M_PREFIX: u8 = 1;
const M_SUFFIX: u8 = 2;
const M_ANY: u8 = 3;
const M_CONTAINS: u8 = 4;
const MAX_CONTAINS_LITERAL: usize = 16; // mirrors TAINT_SUF_MAX in bpf/taint.h
const OP_EXEC: u8 = 0;
const OP_OPEN: u8 = 1;
const OP_WRITE: u8 = 2;
const OP_CONNECT: u8 = 3;
const OP_RECV: u8 = 4;
const OP_UNLINK: u8 = 5;
const C_NONE: u8 = 0;
const C_LINEAGE: u8 = 1;
const C_AFTER: u8 = 2;
const C_TARGET: u8 = 3;
const C_TARGET_ONE_OF: u8 = 4;
const C_EXEC_PATHS: u8 = 5;
const EFFECT_NOTIFY: u8 = 0;
const EFFECT_BLOCK: u8 = 1;
const EFFECT_KILL: u8 = 2;
pub(super) const GATE_IMMEDIATE: i32 = -1;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct CUpdate {
    pub(super) op: u8,
    pub(super) m: u8,
    pub(super) target: [u8; PAT],
    pub(super) arg: [u8; ARG],
    pub(super) add: u64,
    pub(super) del: u64,
    pub(super) gates: u64,
    pub(super) invals: u64,
    pub(super) ipv4: u32,
    pub(super) ipv4_mask: u32,
    pub(super) gate_exit_code: i32,
    pub(super) domain_id: u32,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct CRule {
    pub(super) op: u8,
    pub(super) m: u8,
    pub(super) cond_kind: u8,
    pub(super) cond_neg: u8,
    pub(super) cond_match: u8,
    pub(super) effect: u8,
    pub(super) target: [u8; PAT],
    pub(super) arg: [u8; ARG],
    pub(super) cond_pat: [[u8; PAT]; MAX_KERNEL_TARGET_SET],
    pub(super) cond_count: u8,
    pub(super) _cond_pad: [u8; 1],
    pub(super) req: u64,
    pub(super) forbid: u64,
    pub(super) gate: u64,
    pub(super) rule_id: u32,
    pub(super) source_rule_id: u32,
    pub(super) source_rule_slot: u16,
    pub(super) source_rule_ordinal: u16,
    pub(super) source_rule_digest: u64,
    pub(super) ipv4: u32,
    pub(super) ipv4_mask: u32,
    pub(super) cond_ipv4: [u32; MAX_KERNEL_TARGET_SET],
    pub(super) cond_ipv4_mask: [u32; MAX_KERNEL_TARGET_SET],
    pub(super) gate_idx: u32,
    pub(super) domain_id: u32,
    pub(super) since_mask: u64,
    pub(super) path_anchor_ino: u64,
    pub(super) cond_anchor_ino: [u64; MAX_KERNEL_TARGET_SET],
    pub(super) path_anchor_name_hash: u64,
    pub(super) cond_anchor_name_hash: [u64; MAX_KERNEL_TARGET_SET],
    pub(super) path_anchor_dev: u32,
    pub(super) cond_anchor_dev: [u32; MAX_KERNEL_TARGET_SET],
    pub(super) path_anchor_kind: u8,
    pub(super) cond_anchor_kind: [u8; MAX_KERNEL_TARGET_SET],
    pub(super) _anchor_pad: [u8; 2],
}
#[repr(C)]
#[derive(Clone, Copy)]
struct CConfig {
    n_updates: u32,
    n_rules: u32,
    updates: [CUpdate; MAX_UPDATES],
    rules: [CRule; MAX_RULES],
}

fn boxed_config_zeroed() -> Box<CConfig> {
    let mut config = Box::<CConfig>::new_uninit();
    unsafe {
        std::ptr::write_bytes(config.as_mut_ptr(), 0, 1);
        config.assume_init()
    }
}

fn boxed_config_from_bytes(bytes: &[u8]) -> Box<CConfig> {
    assert_eq!(bytes.len(), std::mem::size_of::<CConfig>());
    let mut config = Box::<CConfig>::new_uninit();
    unsafe {
        std::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            config.as_mut_ptr().cast::<u8>(),
            bytes.len(),
        );
        config.assume_init()
    }
}

fn set_cstr(dst: &mut [u8], s: &str, field: &str) -> Result<(), String> {
    let b = s.as_bytes();
    let max = dst.len().saturating_sub(1);
    if b.contains(&0) {
        return Err(format!("{field} contains an embedded NUL byte"));
    }
    if b.len() > max {
        return Err(format!(
            "{field} is {} UTF-8 bytes; maximum is {max}",
            b.len()
        ));
    }
    dst[..b.len()].copy_from_slice(b);
    dst[b.len()] = 0;
    Ok(())
}

fn set_packed_exec_identity(
    dst: &mut [[u8; PAT]; MAX_KERNEL_TARGET_SET],
    index: usize,
    value: &str,
) -> Result<(), String> {
    if index >= MAX_TARGET_SET {
        return Err("packed exec target index exceeds logical maximum".into());
    }
    let slot = index / 4;
    let offset = (index % 4) * 32;
    set_cstr(
        &mut dst[slot][offset..offset + 32],
        value,
        "lowered target-one-of exec identity",
    )
}

fn fixed_pattern_hash(value: &str, field: &str) -> Result<u64, String> {
    let mut padded = [0u8; PAT];
    set_cstr(&mut padded, value, field)?;
    Ok(padded
        .into_iter()
        .fold(0xcbf29ce484222325u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3)
        }))
}

/// (match, literal) lowering for exec-side patterns (matched on comm).
pub(super) fn lower_exec(pat: &str) -> (u8, String) {
    if pat == "*" || pat == "**" || pat == "**/*" {
        return (M_ANY, String::new());
    }
    let exact = !pat.contains('*') && !pat.contains('?');
    let canonical = if exact && pat.contains('/') {
        std::fs::canonicalize(pat).ok()
    } else if exact {
        std::env::var_os("PATH").and_then(|path| {
            std::env::split_paths(&path)
                .map(|root| root.join(pat))
                .find(|candidate| candidate.is_file())
                .and_then(|candidate| std::fs::canonicalize(candidate).ok())
        })
    } else {
        None
    };
    let canonical_text = canonical
        .as_ref()
        .map(|path| path.to_string_lossy().into_owned());
    let lowered = canonical_text.as_deref().unwrap_or(pat);
    let base = lowered.rsplit('/').next().unwrap_or(lowered);
    if let Some(stripped) = base.strip_suffix('*') {
        (M_PREFIX, stripped.to_string())
    } else {
        (M_EXACT, base.to_string())
    }
}

fn shorten_contains_literal(lit: &str) -> String {
    if lit.len() <= MAX_CONTAINS_LITERAL {
        return lit.to_string();
    }
    let trimmed = lit.trim_start_matches('/');
    if trimmed.len() <= MAX_CONTAINS_LITERAL {
        return trimmed.to_string();
    }
    for (idx, _) in trimmed.match_indices('/') {
        let candidate = &trimmed[idx + 1..];
        if !candidate.is_empty() && candidate.len() <= MAX_CONTAINS_LITERAL {
            return candidate.to_string();
        }
    }
    let last = trimmed.rsplit('/').next().unwrap_or(trimmed);
    if !last.is_empty() && last.len() <= MAX_CONTAINS_LITERAL {
        return last.to_string();
    }
    let start = trimmed.len().saturating_sub(MAX_CONTAINS_LITERAL);
    trimmed[start..].to_string()
}

fn shorten_repo_relative_exact_literal(path: &str) -> String {
    if path.len() <= MAX_CONTAINS_LITERAL {
        return path.to_string();
    }
    for (idx, _) in path.match_indices('/') {
        let candidate = &path[idx + 1..];
        if candidate.contains('/') && candidate.len() <= MAX_CONTAINS_LITERAL {
            return candidate.to_string();
        }
    }
    if let Some((parent, _base)) = path.rsplit_once('/') {
        return shorten_contains_literal(&format!("{}/", parent));
    }
    shorten_contains_literal(path)
}

/// (match, literal) lowering for path patterns.
fn lower_path(pat: &str) -> (u8, String) {
    if pat == "*" || pat == "**" || pat == "**/*" {
        return (M_ANY, String::new());
    }
    let repo_relative = !pat.starts_with('/');
    // **/middle/** → contains "/middle/" (substring search)
    if let Some(inner) = pat.strip_prefix("**/").and_then(|r| r.strip_suffix("/**")) {
        if !inner.contains('*') {
            return (M_CONTAINS, shorten_contains_literal(&format!("/{inner}/")));
        }
    }
    // **/middle/* → contains "/middle/" (files directly inside)
    if let Some(inner) = pat.strip_prefix("**/").and_then(|r| r.strip_suffix("/*")) {
        if !inner.contains('*') {
            return (M_CONTAINS, shorten_contains_literal(&format!("/{inner}/")));
        }
    }
    if let Some(inner) = pat.strip_prefix("**/") {
        if let Some(suffix) = inner.strip_prefix('*') {
            return (M_SUFFIX, suffix.to_string());
        }
        if !inner.contains('*') {
            return (M_SUFFIX, format!("/{inner}"));
        }
        return (M_CONTAINS, shorten_contains_literal(inner));
    }
    if let Some(p) = pat.strip_suffix("/**") {
        if repo_relative {
            if !p.contains('*') {
                return (M_CONTAINS, shorten_contains_literal(&format!("{}/", p)));
            }
        } else {
            return (M_PREFIX, format!("{}/", p));
        }
    }
    if let Some(p) = pat.strip_suffix("**") {
        if repo_relative {
            if !p.contains('*') {
                return (M_CONTAINS, shorten_contains_literal(p));
            }
        } else {
            return (M_PREFIX, p.to_string());
        }
    }
    if let Some(p) = pat.strip_suffix("/*") {
        if repo_relative {
            if !p.contains('*') {
                return (M_CONTAINS, shorten_contains_literal(&format!("{}/", p)));
            }
        } else {
            return (M_PREFIX, format!("{}/", p));
        }
    }
    if let Some(p) = pat.strip_prefix('*') {
        if repo_relative {
            return (M_CONTAINS, shorten_contains_literal(p));
        }
        return (M_SUFFIX, p.to_string());
    }
    if let Some(idx) = pat.find('*') {
        if repo_relative {
            return (M_CONTAINS, shorten_contains_literal(&pat[..idx]));
        }
        return (M_PREFIX, pat[..idx].to_string());
    }
    if repo_relative && pat.contains('/') {
        return (M_CONTAINS, shorten_repo_relative_exact_literal(pat));
    }
    if repo_relative {
        return (M_CONTAINS, shorten_contains_literal(pat));
    }
    (M_EXACT, pat.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_policy_rule_ids_can_be_stably_remapped() {
        let mut compiled=crate::dsl::compile_str("rule first:\n  notify exec \"one\"\n  because \"one\"\nrule second:\n  block exec \"two\"\n  because \"two\"\n").expect("compile");
        compiled.remap_rule_ids(&[41, 77]).expect("remap");
        let cfg = boxed_config_from_bytes(&compiled.bytes);
        assert_eq!(cfg.rules[0].rule_id, 41);
        assert_eq!(cfg.rules[1].rule_id, 77);
        assert!(compiled.remap_rule_ids(&[1]).is_err());
    }

    #[test]
    fn repo_relative_paths_match_absolute_runtime_paths() {
        assert_eq!(
            lower_path("pyproject.toml"),
            (M_CONTAINS, "pyproject.toml".into())
        );
        assert_eq!(
            lower_path("src/google/adk/agents/config_schemas/AgentConfig.json"),
            (M_CONTAINS, "config_schemas/".into())
        );
        assert_eq!(
            lower_path("ui/src/i18n/locales/en.ts"),
            (M_CONTAINS, "locales/en.ts".into())
        );
        assert_eq!(
            lower_path("codex-rs/app-server-protocol/schema/typescript/v2/**"),
            (M_CONTAINS, "typescript/v2/".into())
        );
        assert_eq!(
            lower_path("packages/oh-my-opencode-*/bin/**"),
            (M_CONTAINS, "oh-my-opencode-".into())
        );
        assert_eq!(
            lower_path("src/browser_harness/**"),
            (M_CONTAINS, "browser_harness/".into())
        );
        assert_eq!(
            lower_path("ui/src/i18n/locales/*.ts"),
            (M_CONTAINS, "i18n/locales/".into())
        );
        assert_eq!(lower_path("**/*.js"), (M_SUFFIX, ".js".into()));
        assert_eq!(lower_path("**/sec.env"), (M_SUFFIX, "/sec.env".into()));
        assert_eq!(lower_path("**/*"), (M_ANY, String::new()));
    }

    #[test]
    fn absolute_paths_keep_absolute_semantics() {
        assert_eq!(
            lower_path("/tmp/guarded/**"),
            (M_PREFIX, "/tmp/guarded/".into())
        );
        assert_eq!(
            lower_path("/tmp/guarded/file.txt"),
            (M_EXACT, "/tmp/guarded/file.txt".into())
        );
    }

    #[test]
    fn path_patterns_preserve_127_utf8_bytes_without_truncation() {
        let path = format!("/{}", "a".repeat(PAT - 2));
        assert_eq!(path.len(), PAT - 1);
        let policy = crate::dsl::parse::parse(&format!(
            "rule long_path:\n  block write file \"{path}\"\n  because \"boundary\"\n"
        ))
        .expect("parse long path policy");
        let compiled = compile(&policy).expect("compile 127-byte path");
        let cfg = boxed_config_from_bytes(&compiled.bytes);
        assert_eq!(&cfg.rules[0].target[..path.len()], path.as_bytes());
        assert_eq!(cfg.rules[0].target[path.len()], 0);
    }

    #[test]
    fn path_patterns_reject_128_utf8_bytes_instead_of_truncating() {
        let path = format!("/{}", "a".repeat(PAT - 1));
        assert_eq!(path.len(), PAT);
        let policy = crate::dsl::parse::parse(&format!(
            "rule too_long:\n  block write file \"{path}\"\n  because \"boundary\"\n"
        ))
        .expect("parse overlong path policy");
        let error = match compile(&policy) {
            Ok(_) => panic!("128-byte path must fail closed"),
            Err(error) => error,
        };
        assert!(
            error.contains("128 UTF-8 bytes; maximum is 127"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn exec_wildcard_patterns_match_any_comm() {
        assert_eq!(lower_exec("*"), (M_ANY, String::new()));
        assert_eq!(lower_exec("**"), (M_ANY, String::new()));
        assert_eq!(lower_exec("**/*"), (M_ANY, String::new()));
    }

    #[test]
    fn endpoint_sources_lower_to_connect_and_recv_updates() {
        let pol = crate::dsl::parse::parse(r#"source NET = endpoint "127.0.0.1""#)
            .expect("parse endpoint source");
        let compiled = compile(&pol).expect("compile endpoint source");
        let cfg = boxed_config_from_bytes(&compiled.bytes);
        assert_eq!(cfg.n_updates, 2);
        let ops = [cfg.updates[0].op, cfg.updates[1].op];
        assert!(ops.contains(&OP_CONNECT), "missing connect update: {ops:?}");
        assert!(ops.contains(&OP_RECV), "missing recv update: {ops:?}");
    }

    #[test]
    fn unlink_rules_keep_a_distinct_kernel_operation_from_write() {
        let pol = crate::dsl::parse::parse(
            r#"
            rule mutations:
              block write file "/tmp/item"
              block unlink file "/tmp/item"
              because "different operations must not over-block each other"
            "#,
        )
        .expect("parse mutation rules");
        let compiled = compile(&pol).expect("compile mutation rules");
        let cfg = boxed_config_from_bytes(&compiled.bytes);
        assert_eq!(cfg.n_rules, 2);
        assert_eq!(cfg.rules[0].op, OP_WRITE);
        assert_eq!(cfg.rules[1].op, OP_UNLINK);
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn exact_exec_symlink_lowers_to_resolved_executable_basename() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!(
            "actplane-lower-exec-symlink-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("create exec symlink root");
        let link = root.join("policy-tool");
        symlink("/bin/true", &link).expect("create exec symlink");
        let canonical = std::fs::canonicalize(&link).expect("canonical exec symlink");
        let expected = canonical.file_name().unwrap().to_string_lossy().to_string();

        assert_eq!(
            lower_exec(link.to_string_lossy().as_ref()),
            (M_EXACT, expected)
        );

        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_dir(&root);
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn target_one_of_collapses_exec_aliases_to_one_identity() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!(
            "actplane-lower-exec-aliases-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("create exec aliases root");
        let first = root.join("first-tool");
        let second = root.join("second-tool");
        symlink("/bin/true", &first).expect("create first exec alias");
        symlink("/bin/true", &second).expect("create second exec alias");

        let policy = crate::dsl::parse::parse(&format!(
            "rule aliases:\n  block exec \"*\" unless target-one-of \"{}\" \"{}\"\n  because \"aliases denote one executable\"\n",
            first.display(),
            second.display()
        ))
        .expect("parse exec aliases");
        let compiled = compile(&policy).expect("compile exec aliases");
        let cfg = boxed_config_from_bytes(&compiled.bytes);
        let canonical = std::fs::canonicalize("/bin/true").expect("canonical true");
        let expected = canonical.file_name().unwrap().to_string_lossy();

        assert_eq!(cfg.rules[0].cond_kind, C_TARGET);
        assert!(pat_eq(&cfg.rules[0].cond_pat[0], expected.as_ref()));

        let _ = std::fs::remove_file(&first);
        let _ = std::fs::remove_file(&second);
        let _ = std::fs::remove_dir(&root);
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn exact_bare_exec_lowers_through_path_to_kernel_identity() {
        let path = std::env::var_os("PATH").expect("PATH");
        let executable = std::env::split_paths(&path)
            .map(|root| root.join("sh"))
            .find(|candidate| candidate.is_file())
            .expect("sh on PATH");
        let canonical = std::fs::canonicalize(executable).expect("canonical sh");
        let expected = canonical.file_name().unwrap().to_string_lossy().to_string();

        assert_eq!(lower_exec("sh"), (M_EXACT, expected));
    }

    #[test]
    fn hostname_endpoint_sources_resolve_to_ipv4_updates() {
        let pol = crate::dsl::parse::parse(r#"source NET = endpoint "localhost""#)
            .expect("parse endpoint source");
        let compiled = compile(&pol).expect("compile endpoint source");
        assert_eq!(
            compiled.endpoint_resolutions.get("localhost"),
            Some(&vec!["127.0.0.1".to_string()])
        );

        let cfg = boxed_config_from_bytes(&compiled.bytes);
        let (localhost, mask) = lower_ipv4("127.0.0.1");
        assert_eq!(cfg.n_updates, 2);
        for update in &cfg.updates[..cfg.n_updates as usize] {
            assert_eq!(update.ipv4, localhost);
            assert_eq!(update.ipv4_mask, mask);
        }
    }

    #[test]
    fn hostname_endpoint_rule_resolves_to_ipv4_matcher() {
        let pol = crate::dsl::parse::parse(
            r#"
            rule local:
              notify connect endpoint "localhost" if true
              because "local host"
            "#,
        )
        .expect("parse endpoint rule");
        let compiled = compile(&pol).expect("compile endpoint rule");
        let cfg = boxed_config_from_bytes(&compiled.bytes);
        let (localhost, mask) = lower_ipv4("127.0.0.1");
        assert_eq!(cfg.n_rules, 1);
        assert_eq!(cfg.rules[0].ipv4, localhost);
        assert_eq!(cfg.rules[0].ipv4_mask, mask);
    }

    #[test]
    fn exec_path_set_preserves_both_paths_and_rejects_truncation() {
        let rule = |paths: &str| format!(
            "rule tools:\n  block exec \"*\" unless exec-path-in {paths}\n  because \"exact programs\"\n"
        );
        let compiled = crate::dsl::compile_str(&rule(r#""/a/python" "/b/python""#))
            .expect("same basename at different paths");
        let cfg = boxed_config_from_bytes(&compiled.bytes);
        let entry = &cfg.rules[0];
        assert_eq!((entry.cond_kind, entry.cond_count), (C_EXEC_PATHS, 2));
        assert_eq!(&entry.cond_pat[0][..10], b"/a/python\0");
        assert_eq!(&entry.cond_pat[0][64..74], b"/b/python\0");
        for invalid in ["python", "/a/*", "/a/../b", &format!("/{}", "é".repeat(32))] {
            assert!(crate::dsl::compile_str(&rule(&format!("\"{invalid}\""))).is_err());
        }
    }

    #[test]
    fn target_one_of_accepts_sixty_four_exact_exec_identities() {
        let targets = (0..MAX_TARGET_SET)
            .map(|index| format!("\"tool-{index}\""))
            .collect::<Vec<_>>()
            .join(" ");
        let policy = crate::dsl::parse::parse(&format!(
            "rule tools:\n  block exec \"*\" unless target-one-of {targets}\n  because \"bounded tool set\"\n"
        ))
        .expect("parse maximum target set");
        let compiled = compile(&policy).expect("compile maximum target set");
        let cfg = boxed_config_from_bytes(&compiled.bytes);
        assert_eq!(cfg.rules[0].cond_count, MAX_TARGET_SET as u8);
        let packed_identity = |index: usize| {
            let slot = index / 4;
            let offset = (index % 4) * 32;
            let field = &cfg.rules[0].cond_pat[slot][offset..offset + 32];
            let end = field.iter().position(|byte| *byte == 0).unwrap_or(32);
            std::str::from_utf8(&field[..end]).unwrap()
        };
        assert_eq!(packed_identity(31), "tool-31");
        assert_eq!(packed_identity(63), "tool-63");
        let hashes = cfg.rules[0]
            .cond_anchor_ino
            .iter()
            .chain(cfg.rules[0].cond_anchor_name_hash.iter())
            .copied()
            .collect::<Vec<_>>();
        assert!(hashes.iter().all(|hash| *hash != 0));
        assert_eq!(
            hashes.iter().copied().collect::<BTreeSet<_>>().len(),
            MAX_TARGET_SET
        );

        let too_many = format!("{targets} \"tool-{MAX_TARGET_SET}\"");
        assert!(
            crate::dsl::parse::parse(&format!(
                "rule tools:\n  block exec \"*\" unless target-one-of {too_many}\n  because \"too many\"\n"
            ))
            .is_err()
        );
    }

    #[test]
    fn endpoint_target_one_of_lowers_to_exact_ipv4_set() {
        let policy = crate::dsl::parse::parse(
            r#"
            rule network:
              block connect endpoint "*" unless target-one-of "127.0.0.1" "127.0.0.2"
              because "exact endpoints"
            "#,
        )
        .expect("parse endpoint target set");
        let compiled = compile(&policy).expect("compile endpoint target set");
        let cfg = boxed_config_from_bytes(&compiled.bytes);
        assert_eq!(cfg.rules[0].cond_count, 2);
        assert_eq!(
            (cfg.rules[0].cond_ipv4[0], cfg.rules[0].cond_ipv4_mask[0]),
            lower_ipv4("127.0.0.1")
        );
        assert_eq!(
            (cfg.rules[0].cond_ipv4[1], cfg.rules[0].cond_ipv4_mask[1]),
            lower_ipv4("127.0.0.2")
        );
    }

    #[test]
    fn wildcard_hostnames_are_not_resolved_as_exact_hosts() {
        assert_eq!(hostname_candidate("*.internal"), None);
        assert_eq!(hostname_candidate("api.internal"), Some("api.internal"));
    }
}

fn ipv4_to_kernel(addr: Ipv4Addr) -> u32 {
    let octets = addr.octets();
    (octets[0] as u32)
        | ((octets[1] as u32) << 8)
        | ((octets[2] as u32) << 16)
        | ((octets[3] as u32) << 24)
}

fn kernel_ipv4_to_string(ip: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        ip & 0xff,
        (ip >> 8) & 0xff,
        (ip >> 16) & 0xff,
        (ip >> 24) & 0xff
    )
}

fn looks_like_ipv4_prefix(pat: &str) -> bool {
    if pat == "*" {
        return true;
    }
    let body = pat.trim_end_matches('.');
    !body.is_empty()
        && body
            .split('.')
            .all(|tok| !tok.is_empty() && tok.bytes().all(|b| b.is_ascii_digit()))
}

/// Lower an IPv4 prefix/host pattern to (net, mask) in the same byte order as
/// the kernel's `sin_addr.s_addr` (octet k at bit 8*k). "*" -> match-any (0,0).
/// "10.0.0." -> /24, "10.0.0.5" -> /32.
fn lower_numeric_ipv4(pat: &str) -> Option<(u32, u32)> {
    if pat == "*" {
        return Some((0, 0));
    }
    let body = pat.strip_suffix('.').unwrap_or(pat);
    let mut net: u32 = 0;
    let mut mask: u32 = 0;
    let mut k = 0u32;
    for tok in body.split('.') {
        if k >= 4 {
            break;
        }
        match tok.parse::<u8>() {
            Ok(o) => {
                net |= (o as u32) << (8 * k);
                mask |= 0xffu32 << (8 * k);
                k += 1;
            }
            Err(_) => return None,
        }
    }
    if k == 0 { None } else { Some((net, mask)) }
}

#[cfg(test)]
fn lower_ipv4(pat: &str) -> (u32, u32) {
    lower_numeric_ipv4(pat).unwrap_or((0, u32::MAX))
}

fn hostname_candidate(pat: &str) -> Option<&str> {
    if pat == "*" || pat.contains('*') || pat.contains(':') || looks_like_ipv4_prefix(pat) {
        return None;
    }
    let host = pat.trim_end_matches('.');
    if host.is_empty() || host.contains('/') {
        return None;
    }
    if host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        Some(host)
    } else {
        None
    }
}

fn resolve_hostname_ipv4s(host: &str) -> Vec<u32> {
    if host.eq_ignore_ascii_case("localhost") {
        return vec![ipv4_to_kernel(Ipv4Addr::new(127, 0, 0, 1))];
    }
    let Ok(addrs) = (host, 0).to_socket_addrs() else {
        return Vec::new();
    };
    let mut out = BTreeSet::new();
    for addr in addrs {
        if let SocketAddr::V4(v4) = addr {
            out.insert(ipv4_to_kernel(*v4.ip()));
        }
    }
    out.into_iter().collect()
}

struct Ctx {
    labels: HashMap<String, u64>,
    used_labels: u64,
    updates: Vec<CUpdate>,
    gate_bits: HashMap<(u8, u8, String, Option<u8>), (u64, u32)>,
    next_gate: u32,
    inval_slots: HashMap<(u8, u8, String, String), u32>,
    next_inval: u32,
    endpoint_cache: HashMap<String, Vec<(u32, u32)>>,
    endpoint_resolutions: HashMap<String, Vec<String>>,
}
impl Ctx {
    fn endpoint_matches(&mut self, pat: &str) -> Vec<(u32, u32)> {
        if let Some(matches) = self.endpoint_cache.get(pat) {
            return matches.clone();
        }
        let matches = if let Some(numeric) = lower_numeric_ipv4(pat) {
            vec![numeric]
        } else if let Some(host) = hostname_candidate(pat) {
            let addrs = resolve_hostname_ipv4s(host);
            self.endpoint_resolutions.insert(
                pat.to_string(),
                addrs
                    .iter()
                    .map(|addr| kernel_ipv4_to_string(*addr))
                    .collect(),
            );
            if addrs.is_empty() {
                vec![(0, u32::MAX)]
            } else {
                addrs.into_iter().map(|addr| (addr, u32::MAX)).collect()
            }
        } else {
            vec![(0, u32::MAX)]
        };
        self.endpoint_cache.insert(pat.to_string(), matches.clone());
        matches
    }

    fn endpoint_condition_match(&mut self, pat: &str, negate: bool) -> (u32, u32) {
        let matches = self.endpoint_matches(pat);
        if matches.len() == 1 {
            return matches[0];
        }
        // `unless target PAT` should fail closed when a hostname expands to
        // several A records but the current ABI can store only one condition
        // address. For `target not PAT`, use match-any before negation so the
        // condition is false for every endpoint, and the rule still applies.
        if negate { (0, 0) } else { (0, u32::MAX) }
    }

    fn add_update(&mut self, spec: UpdateSpec<'_>) -> Result<(), String> {
        for u in &mut self.updates {
            if u.op == spec.op
                && u.m == spec.m
                && u.ipv4 == spec.ipv4
                && u.ipv4_mask == spec.ipv4_mask
                && u.gate_exit_code == spec.gate_exit_code
                && pat_eq(&u.target, spec.target)
                && arg_eq(&u.arg, spec.arg)
            {
                u.add |= spec.add;
                u.del |= spec.del;
                u.gates |= spec.gates;
                u.invals |= spec.invals;
                return Ok(());
            }
        }
        if self.updates.len() >= MAX_UPDATES {
            return Err(format!(
                "too many event updates ({} > {})",
                self.updates.len() + 1,
                MAX_UPDATES
            ));
        }
        let mut u = CUpdate {
            op: spec.op,
            m: spec.m,
            target: [0; PAT],
            arg: [0; ARG],
            add: spec.add,
            del: spec.del,
            gates: spec.gates,
            invals: spec.invals,
            ipv4: spec.ipv4,
            ipv4_mask: spec.ipv4_mask,
            gate_exit_code: spec.gate_exit_code,
            domain_id: 0,
        };
        set_cstr(&mut u.target, spec.target, "lowered target pattern")?;
        if !spec.arg.is_empty() {
            set_cstr(&mut u.arg, spec.arg, "argument token")?;
        }
        self.updates.push(u);
        Ok(())
    }

    fn label_bit(&mut self, name: &str) -> Result<u64, String> {
        if let Some(b) = self.labels.get(name) {
            return Ok(*b);
        }
        let bit_idx = (0..64)
            .find(|idx| self.used_labels & (1u64 << idx) == 0)
            .ok_or_else(|| "too many labels (max 64)".to_string())?;
        let b = 1u64 << bit_idx;
        self.used_labels |= b;
        self.labels.insert(name.to_string(), b);
        Ok(b)
    }
    /// Returns (gate bit, gate slot index). The index is what the engine uses to
    /// look up the gate's epoch for staleness; the bit is the v1 latching mask.
    fn gate_bit(
        &mut self,
        gate_op: Op,
        pat: &str,
        gate_exit: Option<u8>,
    ) -> Result<(u64, u32), String> {
        let (low_op, m, lit) = match gate_op {
            Op::Exec => {
                let (m, l) = lower_exec(pat);
                (OP_EXEC, m, l)
            }
            Op::Read | Op::Open => {
                let (m, l) = lower_path(pat);
                (OP_OPEN, m, l)
            }
            Op::Write | Op::Unlink => {
                let (m, l) = lower_path(pat);
                (OP_WRITE, m, l)
            }
            other => {
                return Err(format!(
                    "`after {}` is not supported as a gate (use exec/read/write)",
                    op_name(other)
                ));
            }
        };
        if gate_exit.is_some() && low_op != OP_EXEC {
            return Err("`exits` is only valid on `after exec` gates".into());
        }
        let key = (low_op, m, lit.clone(), gate_exit);
        if let Some(b) = self.gate_bits.get(&key) {
            return Ok(*b);
        }
        if self.next_gate >= 64 || self.next_gate as usize >= MAX_GATES {
            return Err("too many gates".into());
        }
        let idx = self.next_gate;
        let b = 1u64 << idx;
        self.next_gate += 1;
        self.add_update(UpdateSpec {
            op: low_op,
            m,
            target: &lit,
            arg: "",
            add: 0,
            del: 0,
            gates: b,
            invals: 0,
            ipv4: 0,
            ipv4_mask: 0,
            gate_exit_code: gate_exit.map(i32::from).unwrap_or(GATE_IMMEDIATE),
        })?;
        self.gate_bits.insert(key, (b, idx));
        Ok((b, idx))
    }
    /// Allocate (or reuse) a `since` invalidator slot, returning its bit in the
    /// rule's `since_mask`. `op` is the lowered taint_op; the pattern is matched
    /// like a sink target (exec on comm, others on path).
    fn inval_slot(
        &mut self,
        op: u8,
        kind: Kind,
        pat: &str,
        arg: Option<&str>,
    ) -> Result<u64, String> {
        let (m, lit) = if op == OP_EXEC {
            lower_exec(pat)
        } else {
            lower_target(op, kind, pat)
        };
        let arg_s = arg.unwrap_or("");
        let key = (op, m, lit.clone(), arg_s.to_string());
        if let Some(i) = self.inval_slots.get(&key) {
            return Ok(1u64 << *i);
        }
        if self.next_inval >= 64 || self.next_inval as usize >= MAX_INVALS {
            return Err("too many `since` invalidators (max 64)".into());
        }
        let idx = self.next_inval;
        self.next_inval += 1;
        let bit = 1u64 << idx;
        self.add_update(UpdateSpec {
            op,
            m,
            target: &lit,
            arg: arg_s,
            add: 0,
            del: 0,
            gates: 0,
            invals: bit,
            ipv4: 0,
            ipv4_mask: 0,
            gate_exit_code: GATE_IMMEDIATE,
        })?;
        self.inval_slots.insert(key, idx);
        Ok(bit)
    }
}

struct UpdateSpec<'a> {
    op: u8,
    m: u8,
    target: &'a str,
    arg: &'a str,
    add: u64,
    del: u64,
    gates: u64,
    invals: u64,
    ipv4: u32,
    ipv4_mask: u32,
    gate_exit_code: i32,
}

fn pat_eq(buf: &[u8; PAT], s: &str) -> bool {
    let b = s.as_bytes();
    b.len() < PAT && !b.contains(&0) && buf[..b.len()] == *b && buf[b.len()] == 0
}

fn arg_eq(buf: &[u8; ARG], s: &str) -> bool {
    let b = s.as_bytes();
    b.len() < ARG && !b.contains(&0) && buf[..b.len()] == *b && buf[b.len()] == 0
}

/// expr -> disjunction of (req_mask, forbid_mask)
fn dnf(e: &Expr, ctx: &mut Ctx) -> Result<Vec<(u64, u64)>, String> {
    Ok(match e {
        Expr::True => vec![(0, 0)],
        Expr::Label(l) => vec![(ctx.label_bit(l)?, 0)],
        Expr::Not(l) => vec![(0, ctx.label_bit(l)?)],
        Expr::Or(a, b) => {
            let mut v = dnf(a, ctx)?;
            v.extend(dnf(b, ctx)?);
            v
        }
        Expr::And(a, b) => {
            let (da, db) = (dnf(a, ctx)?, dnf(b, ctx)?);
            let mut v = Vec::new();
            for (ra, fa) in &da {
                for (rb, fb) in &db {
                    v.push((ra | rb, fa | fb));
                }
            }
            v
        }
    })
}

/// Human-readable verb for a DSL op, used in the feedback payload.
fn op_name(op: Op) -> &'static str {
    match op {
        Op::Exec => "exec",
        Op::Read => "read",
        Op::Open => "open",
        Op::Write => "write",
        Op::Unlink => "unlink",
        Op::Connect => "connect",
        Op::Recv => "recv",
    }
}

fn op_lowers(op: Op) -> Result<&'static [u8], String> {
    match op {
        Op::Exec => Ok(&[OP_EXEC]),
        Op::Read => Ok(&[OP_OPEN]),
        Op::Open => Ok(&[OP_OPEN]),
        Op::Write => Ok(&[OP_WRITE]),
        Op::Unlink => Ok(&[OP_UNLINK]),
        Op::Connect => Ok(&[OP_CONNECT]),
        Op::Recv => Ok(&[OP_RECV]),
    }
}

/// Lower a `since` event op to the single taint_op the engine stamps on. Only
/// read/write/exec can invalidate a gate.
fn inval_op(op: Op) -> Result<u8, String> {
    match op {
        Op::Read | Op::Open => Ok(OP_OPEN),
        Op::Write => Ok(OP_WRITE),
        Op::Unlink => Ok(OP_UNLINK),
        Op::Exec => Ok(OP_EXEC),
        other => Err(format!(
            "`since {}` is not a valid invalidator (use exec/read/write/open/unlink)",
            op_name(other)
        )),
    }
}

fn lower_target(op: u8, kind: Kind, pat: &str) -> (u8, String) {
    let _ = kind;
    match op {
        OP_EXEC => lower_exec(pat),
        OP_CONNECT | OP_RECV => (M_ANY, String::new()),
        _ => lower_path(pat),
    }
}

fn is_canonical_absolute_file_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() > 1
        && !path.ends_with('/')
        && !path.contains("//")
        && !path.chars().any(|ch| matches!(ch, '*' | '?' | '[' | ']'))
        && path
            .split('/')
            .skip(1)
            .all(|component| !component.is_empty() && !matches!(component, "." | ".."))
}

fn lower_effect(effect: Effect) -> u8 {
    match effect {
        Effect::Notify => EFFECT_NOTIFY,
        Effect::Block => EFFECT_BLOCK,
        Effect::Kill => EFFECT_KILL,
    }
}

/// Per-lowered-rule metadata, indexed by `rule_id`, kept Rust-side for building
/// the corrective-feedback payload (docs/feedback-design.md §6).
#[derive(Clone)]
pub struct RuleMeta {
    pub name: String,
    pub reason: String,
    pub effect: Effect,
    /// Operations represented by this lowered rule. This is usually a single
    /// DSL op, kept as a list for compatibility with existing feedback code.
    pub ops: Vec<String>,
    pub clause_op: String,
    pub kernel_op: String,
    pub target_kind: Kind,
    pub target_pattern: String,
    pub target_arg: Option<String>,
    pub clause_source_index: usize,
    pub source_rule_digest: u64,
    pub source: Option<RuleSourceMeta>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSourceMeta {
    pub source_ref: String,
    pub binding_mode: Option<String>,
    pub start_line: usize,
    pub end_line: usize,
    pub text: String,
    pub clause_start_line: Option<usize>,
    pub clause_end_line: Option<usize>,
    pub clause_text: Option<String>,
}

pub struct Compiled {
    pub bytes: Vec<u8>,
    pub reasons: Vec<String>, // indexed by lowered rule_id
    pub meta: Vec<RuleMeta>,  // indexed by lowered rule_id
    pub labels: HashMap<String, u64>,
    /// Stable semantic slots carried between immutable runtime snapshots.
    pub semantic_symbols: SemanticSymbols,
    /// Exact hostname endpoint patterns that were resolved at compile time.
    /// Non-empty values are the IPv4 A records expanded into kernel matchers;
    /// an empty value means resolution was attempted but yielded no IPv4.
    pub endpoint_resolutions: HashMap<String, Vec<String>>,
}

impl Compiled {
    /// The lowered kernel tables this policy compiled to, bounded to the
    /// `n_updates`/`n_rules` rows actually in use (the rest of the fixed blob
    /// is zero padding).
    ///
    /// These are decoded from the current serialized blob rather than a cached
    /// copy. Runtime remapping updates `bytes`, so decoding here keeps the
    /// simulator on the exact IR that would be installed in the kernel.
    pub(super) fn tables(&self) -> (Vec<CUpdate>, Vec<CRule>) {
        assert_eq!(
            self.bytes.len(),
            std::mem::size_of::<CConfig>(),
            "compiled policy has an unexpected kernel ABI size"
        );
        let config = boxed_config_from_bytes(&self.bytes);
        (
            config.updates[..config.n_updates as usize].to_vec(),
            config.rules[..config.n_rules as usize].to_vec(),
        )
    }
}

/// Direct lowering result for exactly one logical DSL rule. Unlike `Compiled`,
/// this owns only the emitted rule entries and never allocates the fixed-size
/// 128-rule kernel configuration blob.
pub struct CompiledRuleFragment {
    rules: Vec<CRule>,
    pub reasons: Vec<String>,
    pub meta: Vec<RuleMeta>,
    pub labels: HashMap<String, u64>,
    pub semantic_symbols: SemanticSymbols,
    pub endpoint_resolutions: HashMap<String, Vec<String>>,
}

pub type GateSymbolKey = (u8, u8, String, Option<u8>);
pub type InvalidationSymbolKey = (u8, u8, String, String);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SemanticSymbols {
    pub labels: HashMap<String, u64>,
    pub gate_slots: HashMap<GateSymbolKey, u32>,
    pub invalidation_slots: HashMap<InvalidationSymbolKey, u32>,
}

impl Compiled {
    /// Replace dense compile-local rule ids with stable ids allocated by a
    /// runtime-domain symbol table. The kernel ABI stays unchanged; only the
    /// id carried by each lowered rule is rewritten.
    pub fn remap_rule_ids(&mut self, rule_ids: &[u32]) -> Result<(), String> {
        if rule_ids.len() != self.meta.len() {
            return Err(format!(
                "stable rule id count {} does not match compiled rule count {}",
                rule_ids.len(),
                self.meta.len()
            ));
        }
        if self.bytes.len() != std::mem::size_of::<CConfig>() {
            return Err("compiled policy has an unexpected kernel ABI size".into());
        }
        let mut cfg = boxed_config_from_bytes(&self.bytes);
        if cfg.n_rules as usize != rule_ids.len() {
            return Err("compiled policy metadata does not match its kernel rule table".into());
        }
        for (index, rule_id) in rule_ids.iter().copied().enumerate() {
            cfg.rules[index].rule_id = rule_id;
        }
        self.bytes = unsafe {
            std::slice::from_raw_parts(
                cfg.as_ref() as *const CConfig as *const u8,
                std::mem::size_of::<CConfig>(),
            )
        }
        .to_vec();
        Ok(())
    }

    pub fn remap_source_rule_identity(
        &mut self,
        source_rule_ids: &[u32],
        source_rule_slots: &[u16],
        source_rule_ordinals: &[u16],
        source_rule_digests: &[u64],
    ) -> Result<(), String> {
        let count = self.meta.len();
        if source_rule_ids.len() != count
            || source_rule_slots.len() != count
            || source_rule_ordinals.len() != count
            || source_rule_digests.len() != count
        {
            return Err("source rule identity count does not match compiled rule count".into());
        }
        let mut cfg = boxed_config_from_bytes(&self.bytes);
        if cfg.n_rules as usize != count {
            return Err("compiled policy metadata does not match its kernel rule table".into());
        }
        for index in 0..count {
            cfg.rules[index].source_rule_id = source_rule_ids[index];
            cfg.rules[index].source_rule_slot = source_rule_slots[index];
            cfg.rules[index].source_rule_ordinal = source_rule_ordinals[index];
            cfg.rules[index].source_rule_digest = source_rule_digests[index];
        }
        self.bytes = unsafe {
            std::slice::from_raw_parts(
                cfg.as_ref() as *const CConfig as *const u8,
                std::mem::size_of::<CConfig>(),
            )
        }
        .to_vec();
        Ok(())
    }
}

impl CompiledRuleFragment {
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn rule_bytes(&self) -> &[u8] {
        unsafe {
            std::slice::from_raw_parts(
                self.rules.as_ptr().cast::<u8>(),
                self.rules.len() * std::mem::size_of::<CRule>(),
            )
        }
    }

    pub fn remap_rule_ids(&mut self, rule_ids: &[u32]) -> Result<(), String> {
        if rule_ids.len() != self.rules.len() {
            return Err("stable rule id count does not match fragment rule count".into());
        }
        for (rule, rule_id) in self.rules.iter_mut().zip(rule_ids.iter().copied()) {
            rule.rule_id = rule_id;
        }
        Ok(())
    }

    pub fn set_source_rule_identity(
        &mut self,
        source_rule_id: u32,
        source_rule_slot: u16,
        source_rule_digest: u64,
    ) -> Result<(), String> {
        if source_rule_id == 0 {
            return Err("source_rule_id must be nonzero".into());
        }
        for (ordinal, rule) in self.rules.iter_mut().enumerate() {
            rule.source_rule_id = source_rule_id;
            rule.source_rule_slot = source_rule_slot;
            rule.source_rule_ordinal = ordinal
                .try_into()
                .map_err(|_| "fragment rule ordinal exceeds u16")?;
            rule.source_rule_digest = source_rule_digest;
        }
        Ok(())
    }
}

fn collect_label_names(pol: &Policy) -> Vec<String> {
    let mut names = std::collections::BTreeSet::new();
    for s in &pol.sources {
        names.insert(s.label.clone());
    }
    for x in &pol.xforms {
        names.insert(x.label.clone());
    }
    for r in &pol.rules {
        for cl in &r.clauses {
            collect_expr_labels(&cl.when, &mut names);
        }
    }
    names.into_iter().collect()
}

fn validate_label_bindings(labels: &HashMap<String, u64>) -> Result<u64, String> {
    let mut used = 0u64;
    for (name, bit) in labels {
        if name.is_empty() {
            return Err("label names must not be empty".into());
        }
        if *bit == 0 || bit.count_ones() != 1 {
            return Err(format!("label `{name}` has invalid bit mask 0x{bit:x}"));
        }
        if used & *bit != 0 {
            return Err(format!("label bit 0x{bit:x} is assigned more than once"));
        }
        used |= *bit;
    }
    Ok(used)
}

fn collect_expr_labels(expr: &Expr, out: &mut std::collections::BTreeSet<String>) {
    match expr {
        Expr::Label(l) | Expr::Not(l) => {
            out.insert(l.clone());
        }
        Expr::And(a, b) | Expr::Or(a, b) => {
            collect_expr_labels(a, out);
            collect_expr_labels(b, out);
        }
        Expr::True => {}
    }
}

fn logical_rule_digest(rule: &Rule) -> u64 {
    let canonical = format!("{:?}\0{:?}\0{:?}", rule.name, rule.clauses, rule.reason);
    let mut hash = 0xcbf29ce484222325u64;
    for byte in canonical.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

pub fn compile(pol: &Policy) -> Result<Compiled, String> {
    compile_with_symbols(pol, &SemanticSymbols::default())
}

pub fn compile_with_labels(
    pol: &Policy,
    existing_labels: &HashMap<String, u64>,
) -> Result<Compiled, String> {
    compile_with_symbols(
        pol,
        &SemanticSymbols {
            labels: existing_labels.clone(),
            ..SemanticSymbols::default()
        },
    )
}

fn next_stable_slot<K>(slots: &HashMap<K, u32>, kind: &str) -> Result<u32, String> {
    let mut used = 0u64;
    let mut next = 0u32;
    for slot in slots.values().copied() {
        if slot >= 64 {
            return Err(format!("{kind} slot {slot} is outside the 64-slot ABI"));
        }
        let bit = 1u64 << slot;
        if used & bit != 0 {
            return Err(format!("{kind} slot {slot} is assigned more than once"));
        }
        used |= bit;
        next = next.max(slot + 1);
    }
    Ok(next)
}

struct LoweredPolicy {
    updates: Vec<CUpdate>,
    rules: Vec<CRule>,
    reasons: Vec<String>,
    meta: Vec<RuleMeta>,
    labels: HashMap<String, u64>,
    semantic_symbols: SemanticSymbols,
    endpoint_resolutions: HashMap<String, Vec<String>>,
}

fn lower_with_symbols(pol: &Policy, existing: &SemanticSymbols) -> Result<LoweredPolicy, String> {
    let sorted_labels = collect_label_names(pol);
    let pre_labels = existing.labels.clone();
    let used_labels = validate_label_bindings(&pre_labels)?;
    let next_gate = next_stable_slot(&existing.gate_slots, "gate")?;
    let next_inval = next_stable_slot(&existing.invalidation_slots, "invalidation")?;

    let mut ctx = Ctx {
        used_labels,
        labels: pre_labels,
        updates: Vec::new(),
        gate_bits: existing
            .gate_slots
            .iter()
            .map(|(key, slot)| (key.clone(), (1u64 << slot, *slot)))
            .collect(),
        next_gate,
        inval_slots: existing.invalidation_slots.clone(),
        next_inval,
        endpoint_cache: HashMap::new(),
        endpoint_resolutions: HashMap::new(),
    };
    for name in &sorted_labels {
        ctx.label_bit(name)?;
    }
    let mut rules: Vec<CRule> = Vec::new();
    let mut reasons: Vec<String> = Vec::new();
    let mut meta: Vec<RuleMeta> = Vec::new();

    for s in &pol.sources {
        let bit = ctx.label_bit(&s.label)?;
        let (op, m, lit, ipv4, ipv4_mask) = match s.kind {
            Kind::Exec => {
                let (m, lit) = lower_exec(&s.pattern);
                (OP_EXEC, m, lit, 0, 0)
            }
            Kind::File => {
                let (m, lit) = lower_path(&s.pattern);
                (OP_OPEN, m, lit, 0, 0)
            }
            Kind::Endpoint => {
                let endpoints = ctx.endpoint_matches(&s.pattern);
                for (n, mk) in endpoints {
                    for op in [OP_CONNECT, OP_RECV] {
                        ctx.add_update(UpdateSpec {
                            op,
                            m: M_ANY,
                            target: "",
                            arg: "",
                            add: bit,
                            del: 0,
                            gates: 0,
                            invals: 0,
                            ipv4: n,
                            ipv4_mask: mk,
                            gate_exit_code: GATE_IMMEDIATE,
                        })?;
                    }
                }
                continue;
            }
        };
        ctx.add_update(UpdateSpec {
            op,
            m,
            target: &lit,
            arg: "",
            add: bit,
            del: 0,
            gates: 0,
            invals: 0,
            ipv4,
            ipv4_mask,
            gate_exit_code: GATE_IMMEDIATE,
        })?;
    }
    for x in &pol.xforms {
        let bit = ctx.label_bit(&x.label)?;
        let (m, lit) = lower_exec(&x.gate);
        ctx.add_update(UpdateSpec {
            op: OP_EXEC,
            m,
            target: &lit,
            arg: "",
            add: if x.endorse { bit } else { 0 },
            del: if x.endorse { 0 } else { bit },
            gates: 0,
            invals: 0,
            ipv4: 0,
            ipv4_mask: 0,
            gate_exit_code: GATE_IMMEDIATE,
        })?;
    }
    for (source_rule_index, rule) in pol.rules.iter().enumerate() {
        let source_rule_slot: u16 = rules
            .len()
            .try_into()
            .map_err(|_| "source rule slot exceeds u16")?;
        let source_rule_digest = logical_rule_digest(rule);
        let mut source_rule_ordinal = 0u16;
        for cl in &rule.clauses {
            for op in op_lowers(cl.op)? {
                let op = *op;
                let target_matches = if op == OP_CONNECT || op == OP_RECV {
                    ctx.endpoint_matches(&cl.target.pattern)
                        .into_iter()
                        .map(|(ipv4, ipv4_mask)| (M_ANY, String::new(), ipv4, ipv4_mask))
                        .collect::<Vec<_>>()
                } else {
                    let (tm, tlit) = lower_target(op, cl.target.kind, &cl.target.pattern);
                    vec![(tm, tlit, 0, 0)]
                };
                for (tm, tlit, ipv4, ipv4_mask) in target_matches {
                    // condition
                    let (mut ck, mut cneg, mut cm, mut clit, mut gate) =
                        (C_NONE, 0u8, M_EXACT, String::new(), 0u64);
                    let mut cond_patterns = Vec::new();
                    let mut cond_networks = Vec::new();
                    let mut cond_pattern_hashes = Vec::new();
                    let (mut cipv4, mut cipv4_mask) = (0u32, 0u32);
                    let mut gate_idx = 0u32;
                    let mut since_mask = 0u64;
                    match &cl.unless {
                        None => {}
                        Some(Cond::Target { negate, pattern }) => {
                            ck = C_TARGET;
                            cneg = *negate as u8;
                            if op == OP_CONNECT || op == OP_RECV {
                                let (n, mk) = ctx.endpoint_condition_match(pattern, *negate);
                                cipv4 = n;
                                cipv4_mask = mk;
                            } else {
                                let (m, l) = lower_target(op, cl.target.kind, pattern);
                                cm = m;
                                clit = l;
                            }
                        }
                        Some(Cond::TargetOneOf { patterns }) => {
                            let file_set = matches!(op, OP_OPEN | OP_WRITE | OP_UNLINK)
                                && cl.target.kind == Kind::File;
                            let exec_set = op == OP_EXEC && cl.target.kind == Kind::Exec;
                            let endpoint_set = matches!(op, OP_CONNECT | OP_RECV)
                                && cl.target.kind == Kind::Endpoint;
                            if !file_set && !exec_set && !endpoint_set {
                                return Err(
                                    "`target-one-of` is supported only on file open/write/unlink, exec, and endpoint connect/recv rules"
                                        .into(),
                                );
                            }
                            if !(2..=MAX_TARGET_SET).contains(&patterns.len()) {
                                return Err(format!(
                                    "`target-one-of` requires 2 to {MAX_TARGET_SET} exact targets"
                                ));
                            }
                            if !exec_set && patterns.len() > MAX_KERNEL_TARGET_SET {
                                return Err(format!(
                                    "`target-one-of` file and endpoint sets support at most {MAX_KERNEL_TARGET_SET} exact targets"
                                ));
                            }
                            if endpoint_set {
                                let mut seen = BTreeSet::new();
                                for pattern in patterns {
                                    for endpoint in ctx.endpoint_matches(pattern) {
                                        if seen.insert(endpoint) {
                                            cond_networks.push(endpoint);
                                        }
                                    }
                                }
                                if !(2..=MAX_KERNEL_TARGET_SET).contains(&cond_networks.len()) {
                                    return Err(format!(
                                        "`target-one-of` endpoint entries must resolve to 2 to {MAX_KERNEL_TARGET_SET} unique IPv4 targets"
                                    ));
                                }
                            } else {
                                let mut seen = BTreeSet::new();
                                let mut seen_hashes = BTreeSet::new();
                                for pattern in patterns {
                                    let (matcher, literal) =
                                        lower_target(op, cl.target.kind, pattern);
                                    if file_set {
                                        if matcher != M_EXACT
                                            || !is_canonical_absolute_file_path(pattern)
                                            || literal != *pattern
                                            || !seen.insert(literal.clone())
                                        {
                                            return Err(
                                                "`target-one-of` file entries must be unique canonical absolute exact paths"
                                                    .into(),
                                            );
                                        }
                                    } else {
                                        if matcher != M_EXACT
                                            || literal.is_empty()
                                            || literal.as_bytes().len()
                                                > MAX_TARGET_SET_EXEC_IDENTITY_BYTES
                                        {
                                            return Err(
                                                "`target-one-of` exec entries must resolve to exact executable identities of at most 31 UTF-8 bytes"
                                                    .into(),
                                            );
                                        }
                                        // Different command names can resolve to the same
                                        // kernel-visible executable identity (for example,
                                        // python and python3 symlinks). Their allowlist union
                                        // contains one identity, so keep it once.
                                        if !seen.insert(literal.clone()) {
                                            continue;
                                        }
                                    }
                                    let hash = fixed_pattern_hash(
                                        &literal,
                                        "lowered target-one-of pattern",
                                    )?;
                                    if !seen_hashes.insert(hash) {
                                        return Err(
                                            "`target-one-of` exact identities must have unique fixed-field hashes"
                                                .into(),
                                        );
                                    }
                                    cond_patterns.push(literal);
                                    cond_pattern_hashes.push(hash);
                                }
                            }
                            if exec_set && cond_patterns.len() == 1 {
                                ck = C_TARGET;
                                clit = cond_patterns[0].clone();
                            } else {
                                ck = C_TARGET_ONE_OF;
                            }
                            cm = M_EXACT;
                        }
                        Some(Cond::ExecPaths { patterns }) => {
                            if op != OP_EXEC || tm != M_ANY || cl.target.arg.is_some()
                                || cl.effect != Effect::Block {
                                return Err("exec-path-in requires block exec \"*\" without arguments".into());
                            }
                            ck = C_EXEC_PATHS;
                            let mut hashes = BTreeSet::new();
                            for path in patterns {
                                if !is_canonical_absolute_file_path(path) || path.len() > 63
                                    || path.bytes().any(|b| b.is_ascii_control()) {
                                    return Err("exec-path-in requires literal absolute paths of at most 63 UTF-8 bytes".into());
                                }
                                let hash = fixed_pattern_hash(path, "exec path")?;
                                if !hashes.insert(hash) {
                                    return Err("duplicate or colliding exec-path-in entries".into());
                                }
                                cond_patterns.push(path.clone());
                                cond_pattern_hashes.push(hash);
                            }
                        }
                        Some(Cond::LineageIncludes { exec }) => {
                            ck = C_LINEAGE;
                            let (b, _idx) = ctx.gate_bit(Op::Exec, exec, None)?;
                            gate = b;
                        }
                        Some(Cond::After {
                            gate_op,
                            gate_pattern,
                            gate_exit,
                            since,
                        }) => {
                            ck = C_AFTER;
                            let (b, idx) = ctx.gate_bit(*gate_op, gate_pattern, *gate_exit)?;
                            gate = b;
                            gate_idx = idx;
                            for (op, pat, arg) in since {
                                let iop = inval_op(*op)?;
                                since_mask |=
                                    ctx.inval_slot(iop, cl.target.kind, pat, arg.as_deref())?;
                            }
                        }
                    }
                    for (req, forbid) in dnf(&cl.when, &mut ctx)? {
                        let rule_id = meta.len() as u32;
                        reasons.push(rule.reason.clone());
                        meta.push(RuleMeta {
                            name: rule.name.clone(),
                            reason: rule.reason.clone(),
                            effect: cl.effect,
                            ops: vec![op_name(cl.op).to_string()],
                            clause_op: op_name(cl.op).to_string(),
                            kernel_op: kernel_op_name(op).to_string(),
                            target_kind: cl.target.kind,
                            target_pattern: cl.target.pattern.clone(),
                            target_arg: cl.target.arg.clone(),
                            clause_source_index: cl.source_index,
                            source_rule_digest,
                            source: None,
                        });
                        let mut cr = CRule {
                            op,
                            m: tm,
                            cond_kind: ck,
                            cond_neg: cneg,
                            cond_match: cm,
                            effect: lower_effect(cl.effect),
                            target: [0; PAT],
                            arg: [0; ARG],
                            cond_pat: [[0; PAT]; MAX_KERNEL_TARGET_SET],
                            cond_count: cond_patterns.len().max(cond_networks.len()) as u8,
                            _cond_pad: [0; 1],
                            req,
                            forbid,
                            gate,
                            rule_id,
                            source_rule_id: source_rule_index as u32 + 1,
                            source_rule_slot,
                            source_rule_ordinal,
                            source_rule_digest,
                            ipv4,
                            ipv4_mask,
                            cond_ipv4: [0; MAX_KERNEL_TARGET_SET],
                            cond_ipv4_mask: [0; MAX_KERNEL_TARGET_SET],
                            gate_idx,
                            domain_id: 0,
                            since_mask,
                            path_anchor_ino: 0,
                            cond_anchor_ino: [0; MAX_KERNEL_TARGET_SET],
                            path_anchor_name_hash: 0,
                            cond_anchor_name_hash: [0; MAX_KERNEL_TARGET_SET],
                            path_anchor_dev: 0,
                            cond_anchor_dev: [0; MAX_KERNEL_TARGET_SET],
                            path_anchor_kind: 0,
                            cond_anchor_kind: [0; MAX_KERNEL_TARGET_SET],
                            _anchor_pad: [0; 2],
                        };
                        set_cstr(&mut cr.target, &tlit, "lowered target pattern")?;
                        if let Some(a) = &cl.target.arg {
                            set_cstr(&mut cr.arg, a, "argument token")?;
                        }
                        cr.cond_ipv4[0] = cipv4;
                        cr.cond_ipv4_mask[0] = cipv4_mask;
                        if matches!(ck, C_TARGET_ONE_OF | C_EXEC_PATHS) {
                            if !cond_networks.is_empty() {
                                for (index, (network, mask)) in cond_networks.iter().enumerate() {
                                    cr.cond_ipv4[index] = *network;
                                    cr.cond_ipv4_mask[index] = *mask;
                                }
                            } else if op == OP_EXEC {
                                for (index, pattern) in cond_patterns.iter().enumerate() {
                                    if ck == C_EXEC_PATHS {
                                        let offset = (index % 2) * 64;
                                        set_cstr(&mut cr.cond_pat[index / 2][offset..offset + 64], pattern, "exec path")?;
                                    } else {
                                        set_packed_exec_identity(&mut cr.cond_pat, index, pattern)?;
                                    }
                                    if index < MAX_KERNEL_TARGET_SET {
                                        cr.cond_anchor_ino[index] = cond_pattern_hashes[index];
                                    } else {
                                        cr.cond_anchor_name_hash[index - MAX_KERNEL_TARGET_SET] =
                                            cond_pattern_hashes[index];
                                    }
                                }
                            } else {
                                for (index, pattern) in cond_patterns.iter().enumerate() {
                                    set_cstr(
                                        &mut cr.cond_pat[index],
                                        pattern,
                                        "lowered target-one-of pattern",
                                    )?;
                                    cr.cond_anchor_name_hash[index] = cond_pattern_hashes[index];
                                }
                            }
                        } else {
                            set_cstr(&mut cr.cond_pat[0], &clit, "lowered condition pattern")?;
                        }
                        rules.push(cr);
                        source_rule_ordinal = source_rule_ordinal
                            .checked_add(1)
                            .ok_or("source rule ordinal space exhausted")?;
                    }
                }
            }
        }
    }

    if rules.len() > MAX_RULES {
        return Err(format!(
            "too many compiled rules ({} > {})",
            rules.len(),
            MAX_RULES
        ));
    }

    let semantic_symbols = SemanticSymbols {
        labels: ctx.labels.clone(),
        gate_slots: ctx
            .gate_bits
            .iter()
            .map(|(key, (_, slot))| (key.clone(), *slot))
            .collect(),
        invalidation_slots: ctx.inval_slots.clone(),
    };
    Ok(LoweredPolicy {
        updates: ctx.updates,
        rules,
        reasons,
        meta,
        labels: ctx.labels,
        semantic_symbols,
        endpoint_resolutions: ctx.endpoint_resolutions,
    })
}

pub fn compile_with_symbols(pol: &Policy, existing: &SemanticSymbols) -> Result<Compiled, String> {
    let lowered = lower_with_symbols(pol, existing)?;
    let mut cfg = boxed_config_zeroed();
    cfg.n_updates = lowered.updates.len() as u32;
    cfg.n_rules = lowered.rules.len() as u32;
    for (index, update) in lowered.updates.iter().copied().enumerate() {
        cfg.updates[index] = update;
    }
    for (index, rule) in lowered.rules.iter().copied().enumerate() {
        cfg.rules[index] = rule;
    }
    let bytes = unsafe {
        std::slice::from_raw_parts(
            cfg.as_ref() as *const CConfig as *const u8,
            std::mem::size_of::<CConfig>(),
        )
    }
    .to_vec();
    Ok(Compiled {
        bytes,
        reasons: lowered.reasons,
        meta: lowered.meta,
        labels: lowered.labels,
        semantic_symbols: lowered.semantic_symbols,
        endpoint_resolutions: lowered.endpoint_resolutions,
    })
}

pub fn compile_rule_fragment_with_symbols(
    pol: &Policy,
    existing: &SemanticSymbols,
) -> Result<CompiledRuleFragment, String> {
    if !pol.labels.is_empty() || !pol.sources.is_empty() || !pol.xforms.is_empty() {
        return Err(
            "REQUIRES_SNAPSHOT_REPLACE: a rule patch cannot declare labels, sources, or transforms"
                .into(),
        );
    }
    if pol.rules.len() != 1 {
        return Err("a rule patch must contain exactly one `rule` block".into());
    }
    if pol.rules[0].clauses.iter().any(|clause| {
        matches!(
            clause.unless,
            Some(Cond::LineageIncludes { .. }) | Some(Cond::After { .. })
        )
    }) {
        return Err(
            "REQUIRES_SNAPSHOT_REPLACE: lineage, after, and since conditions are not patchable"
                .into(),
        );
    }
    let lowered = lower_with_symbols(pol, existing)?;
    if !lowered.updates.is_empty() || lowered.semantic_symbols != *existing {
        return Err(
            "REQUIRES_SNAPSHOT_REPLACE: the rule patch changes semantic symbols or update entries"
                .into(),
        );
    }
    Ok(CompiledRuleFragment {
        rules: lowered.rules,
        reasons: lowered.reasons,
        meta: lowered.meta,
        labels: lowered.labels,
        semantic_symbols: lowered.semantic_symbols,
        endpoint_resolutions: lowered.endpoint_resolutions,
    })
}

fn kernel_op_name(op: u8) -> &'static str {
    match op {
        OP_EXEC => "exec",
        OP_OPEN => "read",
        OP_WRITE => "write",
        OP_CONNECT => "connect",
        OP_RECV => "recv",
        OP_UNLINK => "unlink",
        _ => "op",
    }
}
