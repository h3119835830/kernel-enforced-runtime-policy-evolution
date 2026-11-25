// SPDX-License-Identifier: MIT
// Copyright (c) 2026 eunomia-bpf org.
//
//! eBPF IFC engine loader (aya).
//!
//! Loads the prebuilt CO-RE object `process.bpf.o` (compiled from the untouched
//! kernel C in this directory), installs the compiled policy into writable BPF
//! array maps, attaches the enforcer, and surfaces `TAINT_VIOLATION` events.
//! Supports runtime policy deltas via `ReloadHandle` (user ring buffer).
//!
//! The config blob is exactly the `struct taint_config` the DSL compiler
//! produces and the kernel maps consume.

use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use aya::maps::{Array, HashMap, Map, MapData, MapError, ProgramArray, RingBuf};
use aya::programs::links::FdLink;
use aya::programs::{Lsm, ProgramFd, TracePoint};
use aya::{Btf, Ebpf, EbpfLoader};

pub mod capability;
use capability::{
    CapState, DeltaRequest, AUTH_ADD_LABEL, AUTH_BIND_RULE, AUTH_DECLASSIFY, AUTH_DELEGATE,
    AUTH_NARROW_SCOPE, AUTH_PATCH_RULE, AUTH_REPLACE_SNAPSHOT, AUTH_REQUIRE_GATE, TARGET_CHILD,
    TARGET_SELF,
};

const BPF_ANY: u64 = 0;
const BPF_NOEXIST: u64 = 1;
pub const GLOBAL_ACTIVE_DOMAIN_ID: u32 = u32::MAX;
pub const DEFAULT_PIN_ROOT: &str = "/sys/fs/bpf/actplane/v1";
pub const PIN_ROOT_ENV: &str = "ACTPLANE_BPF_PIN_ROOT";

// ---- prebuilt eBPF object, 8-byte aligned for aya's ELF parser ----
#[repr(align(8))]
struct Aligned<T: ?Sized>(T);
static OBJECT: &Aligned<[u8]> =
    &Aligned(*include_bytes!(concat!(env!("OUT_DIR"), "/process.bpf.o")));
static LEGACY_OBJECT: &Aligned<[u8]> =
    &Aligned(*include_bytes!("../prebuilt/process-legacy.bpf.o"));
fn object_bytes() -> &'static [u8] {
    &OBJECT.0
}
fn legacy_object_bytes() -> &'static [u8] {
    &LEGACY_OBJECT.0
}

fn running_kernel_version() -> Option<(u32, u32)> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
    let mut parts = release.split('.');
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

pub fn legacy_kernel_required() -> bool {
    running_kernel_version().is_some_and(|version| version < (6, 1))
}

fn raise_legacy_memlock_limit() -> io::Result<()> {
    let limit = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) } == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if running_kernel_version().is_some_and(|version| version < (5, 11)) {
        return Err(err(format!(
            "Linux 5.10 needs unlimited RLIMIT_MEMLOCK: {error}; run as root with CAP_SYS_RESOURCE"
        )));
    }
    eprintln!("ActPlane: warning: could not raise RLIMIT_MEMLOCK ({error}); continuing with memcg accounting");
    Ok(())
}

// ===================== ABI mirrors (must match bpf/taint.h) =====================
// Identical to collector/src/dsl/lower.rs; guarded by abi_size_matches() below.
const PAT: usize = 128;
const ARG: usize = 24;
const MAX_UPDATES: usize = 320;
const MAX_RULES: usize = 128;
const MAX_TARGET_SET: usize = 32;
const MAX_EXEC_TARGET_SET: usize = 64;
pub const MAX_RULE_PATCH_CLAUSES: usize = 8;
pub const RULE_PATCH_ACTIVE: u8 = 1;
pub const RULE_PATCH_DELETED: u8 = 2;
const LEGACY_MAX_UPDATES: usize = 64;
const LEGACY_MAX_RULES: usize = 32;
const MAX_TAINT_LABELS: usize = 64;
pub const MAX_POLICY_SNAPSHOTS: usize = 64;
const M_SUFFIX: u8 = 2;
const M_CONTAINS: u8 = 4;
const M_EXACT: u8 = 0;
const M_PREFIX: u8 = 1;
const M_ANY: u8 = 3;
const OP_EXEC: u8 = 0;
const OP_OPEN: u8 = 1;
const OP_WRITE: u8 = 2;
const OP_CONNECT: u8 = 3;
const OP_RECV: u8 = 4;
const OP_UNLINK: u8 = 5;
const EFFECT_BLOCK: u8 = 1;
const C_TARGET: u8 = 3;
const C_TARGET_ONE_OF: u8 = 4;
const C_EXEC_PATHS: u8 = 5;
const PATH_ANCHOR_EXACT_PARENT: u8 = 1;
const PATH_ANCHOR_PREFIX_ROOT: u8 = 2;
const PATH_ANCHOR_ANY: u8 = 3;
const FEAT_PATH_CONTAINS: u32 = 1 << 0;
const FEAT_PATH_SUFFIX: u32 = 1 << 1;
const FEAT_OPEN_RULES: u32 = 1 << 2;
const FEAT_WRITE_RULES: u32 = 1 << 3;
const FEAT_CONNECT: u32 = 1 << 4;
const FEAT_RECV: u32 = 1 << 5;
const FEAT_FILE_FLOW: u32 = 1 << 6;
const FEAT_BLOCK_EXEC: u32 = 1 << 7;
const FEAT_BLOCK_FILE: u32 = 1 << 8;
const FEAT_BLOCK_CONNECT: u32 = 1 << 9;
const FEAT_UNLINK_RULES: u32 = 1 << 10;
const FEAT_EXEC_PATHS: u32 = 1 << 11;
#[derive(Clone, Debug, Eq, PartialEq)]
struct PinnedEnginePaths {
    root: PathBuf,
}

impl PinnedEnginePaths {
    fn from_env() -> Self {
        Self::new(
            std::env::var_os(PIN_ROOT_ENV)
                .map_or_else(|| PathBuf::from(DEFAULT_PIN_ROOT), PathBuf::from),
        )
    }

    fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn maps_dir(&self) -> PathBuf {
        self.root.join("maps")
    }

    fn links_dir(&self) -> PathBuf {
        self.root.join("links")
    }

    fn map(&self, name: &str) -> PathBuf {
        self.maps_dir().join(name)
    }

    fn link(&self, name: &str) -> PathBuf {
        self.links_dir().join(name)
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CUpdate {
    op: u8,
    m: u8,
    target: [u8; PAT],
    arg: [u8; ARG],
    add: u64,
    del: u64,
    gates: u64,
    invals: u64,
    ipv4: u32,
    ipv4_mask: u32,
    gate_exit_code: i32,
    domain_id: u32,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct CRule {
    op: u8,
    m: u8,
    cond_kind: u8,
    cond_neg: u8,
    cond_match: u8,
    effect: u8,
    target: [u8; PAT],
    arg: [u8; ARG],
    cond_pat: [[u8; PAT]; MAX_TARGET_SET],
    cond_count: u8,
    _cond_pad: [u8; 1],
    req: u64,
    forbid: u64,
    gate: u64,
    rule_id: u32,
    source_rule_id: u32,
    source_rule_slot: u16,
    source_rule_ordinal: u16,
    source_rule_digest: u64,
    ipv4: u32,
    ipv4_mask: u32,
    cond_ipv4: [u32; MAX_TARGET_SET],
    cond_ipv4_mask: [u32; MAX_TARGET_SET],
    gate_idx: u32,
    domain_id: u32,
    since_mask: u64,
    path_anchor_ino: u64,
    cond_anchor_ino: [u64; MAX_TARGET_SET],
    path_anchor_name_hash: u64,
    cond_anchor_name_hash: [u64; MAX_TARGET_SET],
    path_anchor_dev: u32,
    cond_anchor_dev: [u32; MAX_TARGET_SET],
    path_anchor_kind: u8,
    cond_anchor_kind: [u8; MAX_TARGET_SET],
    _anchor_pad: [u8; 2],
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

// proc_state seed (bpf/taint_engine.bpf.h: { u64 labels; u64 lin_gates; }).
#[repr(C)]
#[derive(Clone, Copy)]
struct ProcState {
    labels: u64,
    lin_gates: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PidDomainKey {
    pid: i32,
    domain_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapPolicyMask {
    lo: u64,
    hi: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapPidnsConfig {
    dev: u64,
    ino: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct SnapshotEntryKey {
    snapshot_id: u64,
    domain_id: u32,
    index: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct SnapshotKey {
    snapshot_id: u64,
    domain_id: u32,
    _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct RulePatchKey {
    snapshot_id: u64,
    domain_id: u32,
    source_rule_slot: u16,
    _pad: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct StagedRulePatchKey {
    patch_id: u64,
    domain_id: u32,
    _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RulePatchBundle {
    snapshot_id: u64,
    revision: u64,
    rule_digest: u64,
    source_rule_id: u32,
    source_rule_slot: u16,
    rule_count: u16,
    state: u8,
    _pad: [u8; 7],
    rules: [CRule; MAX_RULE_PATCH_CLAUSES],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RulePatchMask {
    lo: u64,
    hi: u64,
}

/// Effective state of one logical rule in an active immutable snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RulePatchStatus {
    pub snapshot_id: u64,
    pub source_rule_id: u32,
    pub source_rule_slot: u16,
    pub revision: u64,
    pub rule_digest: u64,
    pub state: u8,
    pub rule_count: u16,
}

#[derive(Clone, Copy, Debug)]
pub struct RulePatchApplyResult {
    pub status: RulePatchStatus,
    pub stage: std::time::Duration,
    pub activate: std::time::Duration,
    pub readback: std::time::Duration,
}

/// Immutable policy snapshot metadata mirrored by `te_snapshot_desc`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct SnapshotDescriptor {
    pub snapshot_id: u64,
    pub epoch: u64,
    pub policy_digest: u64,
    pub rule_count: u32,
    pub update_count: u32,
    pub append_rule_head: u32,
    pub append_update_head: u32,
    pub sealed: u32,
    pub _pad: u32,
}

/// Compare-and-swap state expected by a snapshot stage or commit.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct SnapshotExpectation {
    pub snapshot_id: u64,
    pub epoch: u64,
    pub append_rule_head: u32,
    pub append_update_head: u32,
}

unsafe impl aya::Pod for CUpdate {}
unsafe impl aya::Pod for CRule {}
unsafe impl aya::Pod for ProcState {}
unsafe impl aya::Pod for PidDomainKey {}
unsafe impl aya::Pod for CapPolicyMask {}
unsafe impl aya::Pod for CapPidnsConfig {}
unsafe impl aya::Pod for SnapshotEntryKey {}
unsafe impl aya::Pod for SnapshotKey {}
unsafe impl aya::Pod for SnapshotDescriptor {}
unsafe impl aya::Pod for RulePatchKey {}
unsafe impl aya::Pod for StagedRulePatchKey {}
unsafe impl aya::Pod for RulePatchBundle {}
unsafe impl aya::Pod for RulePatchMask {}

// ringbuf event (bpf/process.h: struct event).
const EVENT_TYPE_TAINT_VIOLATION: i32 = 3;
const COMM_LEN: usize = 16;
const FILENAME_LEN: usize = 128;

#[repr(C)]
#[derive(Clone, Copy)]
struct Event {
    etype: i32,
    pid: i32,
    ppid: i32,
    blocked: u32,
    killed: u32,
    effect: u32,
    op: u32,
    domain_id: u32,
    session_root: i32,
    tool_call_tag: u64,
    timestamp_ns: u64,
    policy_snapshot_id: u64,
    policy_epoch: u64,
    policy_digest: u64,
    rule_uid: u64,
    source_rule_id: u32,
    _rule_pad: u32,
    rule_revision: u64,
    rule_digest: u64,
    comm: [u8; COMM_LEN],
    filename: [u8; FILENAME_LEN],
    taint_rule_id: u32,
    conn_ip: u32,
    taint_label: u64,
    matched_label: u64,
    matched_labels: u64,
    prov_label: u64,
    prov_timestamp_ns: u64,
    prov_pid: i32,
    prov_op: u32,
    prov_ip: u32,
    prov_target: [u8; FILENAME_LEN],
}

/// Provenance for the label that caused a policy violation.
#[derive(Debug, Clone)]
pub struct Provenance {
    pub label: u64,
    pub timestamp_ns: u64,
    pub pid: i32,
    pub op: u32,
    pub target: String,
}

/// A policy violation reported by the kernel.
#[derive(Debug, Clone)]
pub struct Violation {
    pub effect: u32, // 0 notify, 1 block, 2 kill
    pub blocked: bool,
    pub killed: bool,
    pub comm: String,
    pub pid: i32,
    pub ppid: i32,
    pub target: String, // exe/path, or "a.b.c.d" for connect
    pub rule_id: u32,
    pub op: u32,
    pub domain_id: u32,
    pub session_root: i32,
    pub tool_call_tag: u64,
    pub label: u64,
    pub matched_label: u64,
    pub matched_labels: u64,
    pub provenance: Option<Provenance>,
    pub timestamp_ns: u64,
    pub policy_snapshot_id: u64,
    pub policy_epoch: u64,
    pub policy_digest: u64,
    pub rule_uid: u64,
    pub source_rule_id: u32,
    pub rule_revision: u64,
    pub rule_digest: u64,
}

/// Parameters for creating a child runtime policy domain and binding a pid to it.
#[derive(Debug, Clone, Copy)]
pub struct ChildDomainSpec {
    pub parent_pid: i32,
    pub parent_id: u32,
    pub child_id: u32,
    pub pid: i32,
    pub scope_id: u32,
    pub labels: u64,
    pub authority_mask: u64,
    pub target_mask: u64,
    pub restrict_mask: u64,
    pub gate_mask: u64,
    pub label_mask: u64,
}

impl Default for ChildDomainSpec {
    fn default() -> Self {
        Self {
            parent_pid: 0,
            parent_id: 0,
            child_id: 0,
            pid: 0,
            scope_id: 0,
            labels: 0,
            authority_mask: 0,
            target_mask: TARGET_SELF,
            restrict_mask: 0,
            gate_mask: 0,
            label_mask: 0,
        }
    }
}

fn scope_subset(new_scope: u32, old_scope: u32) -> bool {
    new_scope == 0 || old_scope == 0 || new_scope >= old_scope
}

fn child_domain_state(parent: &CapState, spec: ChildDomainSpec) -> io::Result<CapState> {
    if spec.parent_pid <= 0 || spec.pid <= 0 {
        return Err(err("parent_pid and pid must both be positive"));
    }
    if spec.parent_id == 0 || spec.child_id == 0 {
        return Err(err("parent_id and child_id must both be set"));
    }
    if spec.parent_id == spec.child_id {
        return Err(err("child domain id must differ from parent domain id"));
    }
    if parent.target_mask & TARGET_CHILD == 0 {
        return Err(err("parent domain cannot target child domains"));
    }
    if parent.authority_mask & AUTH_BIND_RULE == 0 {
        return Err(err("parent domain lacks bind-rule authority"));
    }
    let scope_id = if spec.scope_id == 0 {
        parent.scope_id
    } else {
        spec.scope_id
    };
    if !scope_subset(scope_id, parent.scope_id) {
        return Err(err("child domain scope would widen the parent scope"));
    }
    if spec.target_mask & !(TARGET_SELF | TARGET_CHILD) != 0 {
        return Err(err("child domain target mask contains unknown bits"));
    }
    if spec.authority_mask & !parent.authority_mask != 0 {
        return Err(err("child domain authority exceeds parent authority"));
    }
    if spec.label_mask & !parent.label_mask != 0 {
        return Err(err(
            "child domain label authority exceeds parent label authority",
        ));
    }
    if (spec.labels | spec.restrict_mask) & !parent.label_mask != 0 {
        return Err(err(
            "child domain initial labels exceed parent label authority",
        ));
    }
    if spec.gate_mask & !parent.gate_mask != 0 {
        return Err(err("child domain gate mask exceeds parent gate mask"));
    }
    Ok(CapState {
        parent: spec.parent_id,
        scope_id,
        labels: spec.labels,
        authority_mask: spec.authority_mask,
        target_mask: spec.target_mask,
        restrict_mask: spec.restrict_mask,
        gate_mask: spec.gate_mask,
        label_mask: spec.label_mask,
    })
}

fn merge_cap_state(mut base: CapState, update: CapState) -> CapState {
    if base.parent == 0 {
        base.parent = update.parent;
    }
    if base.scope_id == 0 {
        base.scope_id = update.scope_id;
    }
    base.labels |= update.labels;
    base.authority_mask |= update.authority_mask;
    base.target_mask |= update.target_mask;
    base.restrict_mask |= update.restrict_mask;
    base.gate_mask |= update.gate_mask;
    base.label_mask |= update.label_mask;
    base
}

fn upsert_cap_state<T>(
    states: &mut HashMap<T, u32, CapState>,
    target_id: u32,
    state: CapState,
) -> io::Result<()>
where
    T: std::borrow::Borrow<MapData> + std::borrow::BorrowMut<MapData>,
{
    match states.get(&target_id, BPF_ANY) {
        Ok(existing) => {
            let merged = merge_cap_state(existing, state);
            if merged != existing {
                states
                    .insert(target_id, merged, BPF_ANY)
                    .map_err(|e| err(format!("merge cap_state: {e}")))?;
            }
        }
        Err(MapError::KeyNotFound) => states
            .insert(target_id, state, BPF_NOEXIST)
            .map_err(|e| err(format!("seed cap_state: {e}")))?,
        Err(e) => return Err(err(format!("lookup cap_state: {e}"))),
    }
    Ok(())
}

/// Map-fd backed control handle for binding child domains while the loader polls events.
pub struct DomainHandle {
    cap_task_fd: OwnedFd,
    cap_state_fd: OwnedFd,
    ts_proc_domains_fd: OwnedFd,
    ts_root_fd: OwnedFd,
}

fn dup_cloexec_fd(fd: std::os::fd::RawFd) -> io::Result<OwnedFd> {
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(dup) })
}

fn dup_owned_fd(fd: &OwnedFd) -> io::Result<OwnedFd> {
    dup_cloexec_fd(fd.as_raw_fd())
}

#[allow(dead_code)]
fn dup_hash_map_fd(bpf: &Ebpf, name: &str) -> io::Result<OwnedFd> {
    let map = bpf
        .map(name)
        .ok_or_else(|| err(format!("{name} missing")))?;
    let data = match map {
        Map::HashMap(data) | Map::LruHashMap(data) => data,
        _ => return Err(err(format!("{name} is not a hash map"))),
    };
    dup_cloexec_fd(data.fd().as_fd().as_raw_fd())
}

#[allow(dead_code)]
fn dup_array_map_fd(bpf: &Ebpf, name: &str) -> io::Result<OwnedFd> {
    let map = bpf
        .map(name)
        .ok_or_else(|| err(format!("{name} missing")))?;
    let data = match map {
        Map::Array(data) => data,
        _ => return Err(err(format!("{name} is not an array map"))),
    };
    dup_cloexec_fd(data.fd().as_fd().as_raw_fd())
}

fn ensure_pinned_engine_dirs(paths: &PinnedEnginePaths) -> io::Result<()> {
    for dir in [paths.maps_dir(), paths.links_dir()] {
        std::fs::create_dir_all(dir)?;
    }
    Ok(())
}

fn pin_loaded_maps(
    bpf: &Ebpf,
    paths: &PinnedEnginePaths,
    created: &mut Vec<PathBuf>,
) -> io::Result<()> {
    for (name, map) in bpf.maps() {
        if name.starts_with('.') {
            continue;
        }
        let path = paths.map(name);
        map.pin(&path)
            .map_err(|e| err(format!("pin map {name} at {}: {e}", path.display())))?;
        created.push(path);
    }
    Ok(())
}

fn pin_pending_links(
    paths: &PinnedEnginePaths,
    links: Vec<(String, FdLink)>,
    created: &mut Vec<PathBuf>,
) -> io::Result<()> {
    for (name, link) in links {
        let path = paths.link(&name);
        match link.pin(&path) {
            Ok(_) => {
                created.push(path);
            }
            Err(e) => {
                return Err(err(format!("pin link {name} at {}: {e}", path.display())));
            }
        }
    }
    Ok(())
}

fn pinned_map_data(paths: &PinnedEnginePaths, name: &str) -> io::Result<MapData> {
    let path = paths.map(name);
    MapData::from_pin(&path)
        .map_err(|e| err(format!("open pinned map {name} at {}: {e}", path.display())))
}

fn dup_pinned_map_fd(paths: &PinnedEnginePaths, name: &str) -> io::Result<OwnedFd> {
    let data = pinned_map_data(paths, name)?;
    dup_cloexec_fd(data.fd().as_fd().as_raw_fd())
}

fn open_append_lock() -> io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(std::env::temp_dir().join("actplane.append.lock"))
}

fn open_runtime_lock() -> io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(std::env::temp_dir().join("actplane.runtime.lock"))
}

fn pinned_hash_map<K: aya::Pod, V: aya::Pod>(
    paths: &PinnedEnginePaths,
    name: &str,
) -> io::Result<HashMap<MapData, K, V>> {
    let data = pinned_map_data(paths, name)?;
    HashMap::try_from(Map::HashMap(data)).map_err(|e| err(format!("pinned map {name}: {e}")))
}

fn pinned_engine_policy_features(paths: &PinnedEnginePaths) -> io::Result<u32> {
    let data = pinned_map_data(paths, "te_engine_meta").map_err(|e| {
        err(format!(
            "pinned ActPlane engine has no capability metadata; remove and reinstall the inactive singleton before applying runtime policies: {e}"
        ))
    })?;
    let metadata: Array<MapData, u32> = Array::try_from(Map::Array(data))
        .map_err(|e| err(format!("pinned map te_engine_meta: {e}")))?;
    metadata
        .get(&ENGINE_META_POLICY_FEATURES_SLOT, 0)
        .map_err(|e| err(format!("read pinned engine policy features: {e}")))
}

fn validate_pinned_engine_support(
    paths: &PinnedEnginePaths,
    policy_blobs: &[&[u8]],
) -> io::Result<()> {
    let supported = pinned_engine_policy_features(paths)?;
    for blob in policy_blobs {
        let cfg = config_from_blob(blob, "singleton policy")?;
        validate_supported_features(&cfg, supported, "singleton policy")?;
    }
    Ok(())
}

fn pinned_engine_present(paths: &PinnedEnginePaths) -> io::Result<bool> {
    for name in [
        "rb",
        "cap_req",
        "cap_task",
        "cap_pid_alias",
        "cap_pidns_config",
        "cap_state",
        "cap_policy",
        "cap_snapshot_status",
        "ts_counts",
        "te_snapshot_updates",
        "te_snapshot_rules",
        "te_staged_snapshots",
        "te_active_snapshots",
        "te_staged_rule_patches",
        "te_active_rule_patches",
        "te_active_rule_patch_masks",
        "te_snapshot_stats",
        "ts_proc",
        "ts_proc_domains",
        "ts_root",
        "te_protected_pids",
    ] {
        if !paths.map(name).try_exists()? {
            return Ok(false);
        }
    }
    for name in [
        "handle_fork",
        "handle_exec_args",
        "handle_exit",
        "cap_drain_tick",
        "cap_pid_alias_tick",
    ] {
        if !paths.link(name).try_exists()? {
            return Ok(false);
        }
    }
    if bpf_lsm_active() && !paths.link("enforce_bpf_syscall").try_exists()? {
        return Ok(false);
    }
    Ok(true)
}

fn hash_map_from_fd<K: aya::Pod, V: aya::Pod>(fd: &OwnedFd) -> io::Result<HashMap<MapData, K, V>> {
    let data = MapData::from_fd(dup_owned_fd(fd)?).map_err(|e| err(format!("map from fd: {e}")))?;
    HashMap::try_from(Map::HashMap(data)).map_err(|e| err(format!("typed hash map: {e}")))
}

fn clear_hash_map<K: aya::Pod + Copy, V: aya::Pod + Copy>(
    fd: &OwnedFd,
    what: &str,
) -> io::Result<()> {
    let mut map = hash_map_from_fd::<K, V>(fd)?;
    let keys: Vec<K> = map
        .keys()
        .map(|key| key.map_err(|e| err(format!("list {what}: {e}"))))
        .collect::<io::Result<_>>()?;
    for key in keys {
        ignore_missing_remove(map.remove(&key), &format!("clear {what}"))?;
    }
    Ok(())
}

fn map_get<K: aya::Pod, V: aya::Pod>(
    map: &HashMap<MapData, K, V>,
    key: &K,
    what: &str,
) -> io::Result<V> {
    map.get(key, BPF_ANY)
        .map_err(|e| err(format!("{what}: {e}")))
}

fn map_get_optional<K: aya::Pod, V: aya::Pod>(
    map: &HashMap<MapData, K, V>,
    key: &K,
    what: &str,
) -> io::Result<Option<V>> {
    match map.get(key, BPF_ANY) {
        Ok(v) => Ok(Some(v)),
        Err(MapError::KeyNotFound) => Ok(None),
        Err(e) => Err(err(format!("{what}: {e}"))),
    }
}

fn ignore_missing_remove(result: Result<(), MapError>, what: &str) -> io::Result<()> {
    match result {
        Ok(()) | Err(MapError::KeyNotFound) => Ok(()),
        Err(e) => Err(err(format!("{what}: {e}"))),
    }
}

impl DomainHandle {
    /// Create a child domain below an existing parent domain and bind `spec.pid`.
    ///
    /// The child domain is installed before the pid is made active in `cap_task`,
    /// so a partially written domain cannot affect kernel matching.
    pub fn bind_child_domain(&self, spec: ChildDomainSpec) -> io::Result<()> {
        let mut states: HashMap<_, u32, CapState> = hash_map_from_fd(&self.cap_state_fd)?;
        let parent = map_get(&states, &spec.parent_id, "lookup parent domain")?;
        if map_get_optional(&states, &spec.child_id, "lookup child domain")?.is_some() {
            return Err(err(format!(
                "child domain {} already exists",
                spec.child_id
            )));
        }
        let child = child_domain_state(&parent, spec)?;

        let mut proc: HashMap<_, PidDomainKey, ProcState> =
            hash_map_from_fd(&self.ts_proc_domains_fd)?;
        let mut roots: HashMap<_, i32, i32> = hash_map_from_fd(&self.ts_root_fd)?;
        let mut tasks: HashMap<_, i32, u32> = hash_map_from_fd(&self.cap_task_fd)?;

        let root = map_get_optional(&roots, &spec.parent_pid, "lookup parent root")?
            .unwrap_or(spec.parent_pid);
        states
            .insert(spec.child_id, child, BPF_NOEXIST)
            .map_err(|e| err(format!("seed child cap_state: {e}")))?;
        proc.insert(
            PidDomainKey {
                pid: spec.pid,
                domain_id: spec.child_id,
            },
            ProcState {
                labels: 0,
                lin_gates: 0,
            },
            BPF_ANY,
        )
        .map_err(|e| err(format!("seed child ts_proc_domains: {e}")))?;
        roots
            .insert(spec.pid, root, BPF_ANY)
            .map_err(|e| err(format!("seed child ts_root: {e}")))?;
        tasks
            .insert(spec.pid, spec.child_id, BPF_ANY)
            .map_err(|e| err(format!("bind child cap_task: {e}")))?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TracepointNeed {
    Core,
    CoreExec,
    ExecArgs,
    FileOpen,
    FileWritePath,
    UnlinkPath,
    RenameRuleExit,
    RenameFlowExit,
    FdFlow,
    ConnectOrRecv,
    SendAddr,
    RecvAddr,
    FileIpcAdvanced,
    MmapAdvanced,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TracepointSpec {
    name: &'static str,
    category: &'static str,
    event: &'static str,
    need: TracepointNeed,
}

/// Tracepoint programs. The loader attaches only the subset required by the
/// loaded hook set instead of attaching the entire object by default.
const TRACEPOINTS: &[TracepointSpec] = &[
    TracepointSpec {
        name: "handle_fork",
        category: "sched",
        event: "sched_process_fork",
        need: TracepointNeed::Core,
    },
    TracepointSpec {
        name: "handle_exec",
        category: "sched",
        event: "sched_process_exec",
        need: TracepointNeed::CoreExec,
    },
    TracepointSpec {
        name: "handle_exec_args",
        category: "sched",
        event: "sched_process_exec",
        need: TracepointNeed::ExecArgs,
    },
    TracepointSpec {
        name: "handle_exit",
        category: "sched",
        event: "sched_process_exit",
        need: TracepointNeed::Core,
    },
    TracepointSpec {
        name: "trace_openat",
        category: "syscalls",
        event: "sys_enter_openat",
        need: TracepointNeed::FileOpen,
    },
    TracepointSpec {
        name: "trace_openat_exit",
        category: "syscalls",
        event: "sys_exit_openat",
        need: TracepointNeed::FileOpen,
    },
    TracepointSpec {
        name: "trace_open",
        category: "syscalls",
        event: "sys_enter_open",
        need: TracepointNeed::FileOpen,
    },
    TracepointSpec {
        name: "trace_open_exit",
        category: "syscalls",
        event: "sys_exit_open",
        need: TracepointNeed::FileOpen,
    },
    TracepointSpec {
        name: "trace_openat2",
        category: "syscalls",
        event: "sys_enter_openat2",
        need: TracepointNeed::FileOpen,
    },
    TracepointSpec {
        name: "trace_openat2_exit",
        category: "syscalls",
        event: "sys_exit_openat2",
        need: TracepointNeed::FileOpen,
    },
    TracepointSpec {
        name: "trace_creat",
        category: "syscalls",
        event: "sys_enter_creat",
        need: TracepointNeed::FileWritePath,
    },
    TracepointSpec {
        name: "trace_creat_exit",
        category: "syscalls",
        event: "sys_exit_creat",
        need: TracepointNeed::FileWritePath,
    },
    TracepointSpec {
        name: "trace_truncate",
        category: "syscalls",
        event: "sys_enter_truncate",
        need: TracepointNeed::FileWritePath,
    },
    TracepointSpec {
        name: "trace_truncate_exit",
        category: "syscalls",
        event: "sys_exit_truncate",
        need: TracepointNeed::FileWritePath,
    },
    TracepointSpec {
        name: "trace_pipe",
        category: "syscalls",
        event: "sys_enter_pipe",
        need: TracepointNeed::FileIpcAdvanced,
    },
    TracepointSpec {
        name: "trace_pipe_exit",
        category: "syscalls",
        event: "sys_exit_pipe",
        need: TracepointNeed::FileIpcAdvanced,
    },
    TracepointSpec {
        name: "trace_pipe2",
        category: "syscalls",
        event: "sys_enter_pipe2",
        need: TracepointNeed::FileIpcAdvanced,
    },
    TracepointSpec {
        name: "trace_pipe2_exit",
        category: "syscalls",
        event: "sys_exit_pipe2",
        need: TracepointNeed::FileIpcAdvanced,
    },
    TracepointSpec {
        name: "trace_socketpair",
        category: "syscalls",
        event: "sys_enter_socketpair",
        need: TracepointNeed::FileIpcAdvanced,
    },
    TracepointSpec {
        name: "trace_socketpair_exit",
        category: "syscalls",
        event: "sys_exit_socketpair",
        need: TracepointNeed::FileIpcAdvanced,
    },
    TracepointSpec {
        name: "trace_bind",
        category: "syscalls",
        event: "sys_enter_bind",
        need: TracepointNeed::FileIpcAdvanced,
    },
    TracepointSpec {
        name: "trace_bind_exit",
        category: "syscalls",
        event: "sys_exit_bind",
        need: TracepointNeed::FileIpcAdvanced,
    },
    TracepointSpec {
        name: "trace_accept",
        category: "syscalls",
        event: "sys_enter_accept",
        need: TracepointNeed::FileIpcAdvanced,
    },
    TracepointSpec {
        name: "trace_accept_exit",
        category: "syscalls",
        event: "sys_exit_accept",
        need: TracepointNeed::FileIpcAdvanced,
    },
    TracepointSpec {
        name: "trace_accept4",
        category: "syscalls",
        event: "sys_enter_accept4",
        need: TracepointNeed::FileIpcAdvanced,
    },
    TracepointSpec {
        name: "trace_accept4_exit",
        category: "syscalls",
        event: "sys_exit_accept4",
        need: TracepointNeed::FileIpcAdvanced,
    },
    TracepointSpec {
        name: "trace_unlink",
        category: "syscalls",
        event: "sys_enter_unlink",
        need: TracepointNeed::UnlinkPath,
    },
    TracepointSpec {
        name: "trace_unlinkat",
        category: "syscalls",
        event: "sys_enter_unlinkat",
        need: TracepointNeed::UnlinkPath,
    },
    TracepointSpec {
        name: "trace_rmdir",
        category: "syscalls",
        event: "sys_enter_rmdir",
        need: TracepointNeed::UnlinkPath,
    },
    TracepointSpec {
        name: "trace_rename",
        category: "syscalls",
        event: "sys_enter_rename",
        need: TracepointNeed::FileWritePath,
    },
    TracepointSpec {
        name: "trace_rename_exit",
        category: "syscalls",
        event: "sys_exit_rename",
        need: TracepointNeed::RenameRuleExit,
    },
    TracepointSpec {
        name: "trace_rename_exit_flow",
        category: "syscalls",
        event: "sys_exit_rename",
        need: TracepointNeed::RenameFlowExit,
    },
    TracepointSpec {
        name: "trace_renameat",
        category: "syscalls",
        event: "sys_enter_renameat",
        need: TracepointNeed::FileWritePath,
    },
    TracepointSpec {
        name: "trace_renameat_exit",
        category: "syscalls",
        event: "sys_exit_renameat",
        need: TracepointNeed::RenameRuleExit,
    },
    TracepointSpec {
        name: "trace_renameat_exit_flow",
        category: "syscalls",
        event: "sys_exit_renameat",
        need: TracepointNeed::RenameFlowExit,
    },
    TracepointSpec {
        name: "trace_renameat2",
        category: "syscalls",
        event: "sys_enter_renameat2",
        need: TracepointNeed::FileWritePath,
    },
    TracepointSpec {
        name: "trace_renameat2_exit",
        category: "syscalls",
        event: "sys_exit_renameat2",
        need: TracepointNeed::RenameRuleExit,
    },
    TracepointSpec {
        name: "trace_renameat2_exit_flow",
        category: "syscalls",
        event: "sys_exit_renameat2",
        need: TracepointNeed::RenameFlowExit,
    },
    TracepointSpec {
        name: "trace_connect",
        category: "syscalls",
        event: "sys_enter_connect",
        need: TracepointNeed::ConnectOrRecv,
    },
    TracepointSpec {
        name: "trace_connect_exit",
        category: "syscalls",
        event: "sys_exit_connect",
        need: TracepointNeed::ConnectOrRecv,
    },
    TracepointSpec {
        name: "trace_read",
        category: "syscalls",
        event: "sys_enter_read",
        need: TracepointNeed::FdFlow,
    },
    TracepointSpec {
        name: "trace_read_exit",
        category: "syscalls",
        event: "sys_exit_read",
        need: TracepointNeed::FdFlow,
    },
    TracepointSpec {
        name: "trace_write",
        category: "syscalls",
        event: "sys_enter_write",
        need: TracepointNeed::FdFlow,
    },
    TracepointSpec {
        name: "trace_write_exit",
        category: "syscalls",
        event: "sys_exit_write",
        need: TracepointNeed::FdFlow,
    },
    TracepointSpec {
        name: "trace_mmap",
        category: "syscalls",
        event: "sys_enter_mmap",
        need: TracepointNeed::MmapAdvanced,
    },
    TracepointSpec {
        name: "trace_mmap_exit",
        category: "syscalls",
        event: "sys_exit_mmap",
        need: TracepointNeed::MmapAdvanced,
    },
    TracepointSpec {
        name: "trace_mprotect",
        category: "syscalls",
        event: "sys_enter_mprotect",
        need: TracepointNeed::MmapAdvanced,
    },
    TracepointSpec {
        name: "trace_mprotect_exit",
        category: "syscalls",
        event: "sys_exit_mprotect",
        need: TracepointNeed::MmapAdvanced,
    },
    TracepointSpec {
        name: "trace_mremap",
        category: "syscalls",
        event: "sys_enter_mremap",
        need: TracepointNeed::MmapAdvanced,
    },
    TracepointSpec {
        name: "trace_mremap_exit",
        category: "syscalls",
        event: "sys_exit_mremap",
        need: TracepointNeed::MmapAdvanced,
    },
    TracepointSpec {
        name: "trace_munmap",
        category: "syscalls",
        event: "sys_enter_munmap",
        need: TracepointNeed::MmapAdvanced,
    },
    TracepointSpec {
        name: "trace_munmap_exit",
        category: "syscalls",
        event: "sys_exit_munmap",
        need: TracepointNeed::MmapAdvanced,
    },
    TracepointSpec {
        name: "trace_sendto",
        category: "syscalls",
        event: "sys_enter_sendto",
        need: TracepointNeed::SendAddr,
    },
    TracepointSpec {
        name: "trace_sendto_exit",
        category: "syscalls",
        event: "sys_exit_sendto",
        need: TracepointNeed::SendAddr,
    },
    TracepointSpec {
        name: "trace_recvfrom",
        category: "syscalls",
        event: "sys_enter_recvfrom",
        need: TracepointNeed::RecvAddr,
    },
    TracepointSpec {
        name: "trace_recvfrom_exit",
        category: "syscalls",
        event: "sys_exit_recvfrom",
        need: TracepointNeed::RecvAddr,
    },
    TracepointSpec {
        name: "trace_sendmsg",
        category: "syscalls",
        event: "sys_enter_sendmsg",
        need: TracepointNeed::SendAddr,
    },
    TracepointSpec {
        name: "trace_sendmsg_exit",
        category: "syscalls",
        event: "sys_exit_sendmsg",
        need: TracepointNeed::SendAddr,
    },
    TracepointSpec {
        name: "trace_recvmsg",
        category: "syscalls",
        event: "sys_enter_recvmsg",
        need: TracepointNeed::RecvAddr,
    },
    TracepointSpec {
        name: "trace_recvmsg_exit",
        category: "syscalls",
        event: "sys_exit_recvmsg",
        need: TracepointNeed::RecvAddr,
    },
    TracepointSpec {
        name: "trace_close",
        category: "syscalls",
        event: "sys_enter_close",
        need: TracepointNeed::FdFlow,
    },
    TracepointSpec {
        name: "trace_dup",
        category: "syscalls",
        event: "sys_enter_dup",
        need: TracepointNeed::FdFlow,
    },
    TracepointSpec {
        name: "trace_dup_exit",
        category: "syscalls",
        event: "sys_exit_dup",
        need: TracepointNeed::FdFlow,
    },
    TracepointSpec {
        name: "trace_dup2",
        category: "syscalls",
        event: "sys_enter_dup2",
        need: TracepointNeed::FdFlow,
    },
    TracepointSpec {
        name: "trace_dup2_exit",
        category: "syscalls",
        event: "sys_exit_dup2",
        need: TracepointNeed::FdFlow,
    },
    TracepointSpec {
        name: "trace_dup3",
        category: "syscalls",
        event: "sys_enter_dup3",
        need: TracepointNeed::FdFlow,
    },
    TracepointSpec {
        name: "trace_dup3_exit",
        category: "syscalls",
        event: "sys_exit_dup3",
        need: TracepointNeed::FdFlow,
    },
    TracepointSpec {
        name: "trace_fcntl",
        category: "syscalls",
        event: "sys_enter_fcntl",
        need: TracepointNeed::FdFlow,
    },
    TracepointSpec {
        name: "trace_fcntl_exit",
        category: "syscalls",
        event: "sys_exit_fcntl",
        need: TracepointNeed::FdFlow,
    },
    TracepointSpec {
        name: "trace_sendfile64",
        category: "syscalls",
        event: "sys_enter_sendfile64",
        need: TracepointNeed::FileIpcAdvanced,
    },
    TracepointSpec {
        name: "trace_sendfile64_exit",
        category: "syscalls",
        event: "sys_exit_sendfile64",
        need: TracepointNeed::FileIpcAdvanced,
    },
    TracepointSpec {
        name: "trace_copy_file_range",
        category: "syscalls",
        event: "sys_enter_copy_file_range",
        need: TracepointNeed::FileIpcAdvanced,
    },
    TracepointSpec {
        name: "trace_copy_file_range_exit",
        category: "syscalls",
        event: "sys_exit_copy_file_range",
        need: TracepointNeed::FileIpcAdvanced,
    },
    TracepointSpec {
        name: "trace_splice",
        category: "syscalls",
        event: "sys_enter_splice",
        need: TracepointNeed::FileIpcAdvanced,
    },
    TracepointSpec {
        name: "trace_splice_exit",
        category: "syscalls",
        event: "sys_exit_splice",
        need: TracepointNeed::FileIpcAdvanced,
    },
    TracepointSpec {
        name: "cap_drain_tick",
        category: "syscalls",
        event: "sys_enter_getpid",
        need: TracepointNeed::Core,
    },
    TracepointSpec {
        name: "cap_pid_alias_tick",
        category: "syscalls",
        event: "sys_enter_kill",
        need: TracepointNeed::Core,
    },
];

const EXEC_TAIL_PROGS: &[(u32, &str)] = &[
    (0, "exec_tp_update_simple"),
    (1, "exec_tp_update_prefix"),
    (2, "exec_tp_rule_simple"),
    (3, "exec_tp_rule_complex"),
];

/// LSM programs: (fn name, hook). Attached only when BPF LSM is active.
const LSM_PROGS: &[(&str, &str)] = &[
    ("enforce_bprm_check_security", "bprm_check_security"),
    ("enforce_file_open", "file_open"),
    ("enforce_file_permission", "file_permission"),
    ("enforce_file_truncate", "file_truncate"),
    ("enforce_mmap_file", "mmap_file"),
    ("enforce_file_mprotect", "file_mprotect"),
    ("enforce_path_truncate", "path_truncate"),
    ("enforce_path_unlink", "path_unlink"),
    ("enforce_path_rmdir", "path_rmdir"),
    ("enforce_path_rename", "path_rename"),
    ("enforce_path_mknod", "path_mknod"),
    ("enforce_path_mkdir", "path_mkdir"),
    ("enforce_path_symlink", "path_symlink"),
    ("enforce_path_link", "path_link"),
    ("enforce_socket_connect", "socket_connect"),
    ("enforce_socket_recvmsg", "socket_recvmsg"),
    ("enforce_task_kill", "task_kill"),
    ("enforce_ptrace_access_check", "ptrace_access_check"),
    ("enforce_bpf_syscall", "bpf"),
];

const ALL_HOOK_FEATURES: u32 = FEAT_CONNECT
    | FEAT_RECV
    | FEAT_FILE_FLOW
    | FEAT_BLOCK_EXEC
    | FEAT_BLOCK_FILE
    | FEAT_BLOCK_CONNECT;
const ALL_POLICY_FEATURES: u32 = FEAT_PATH_CONTAINS
    | FEAT_PATH_SUFFIX
    | FEAT_OPEN_RULES
    | FEAT_WRITE_RULES
    | FEAT_UNLINK_RULES
    | ALL_HOOK_FEATURES;
const PINNED_POLICY_FEATURES: u32 = ALL_HOOK_FEATURES;
const ENGINE_META_POLICY_FEATURES_SLOT: u32 = 0;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HookProfile {
    Minimal,
    Full,
}

impl HookProfile {
    fn from_env() -> Self {
        match std::env::var("ACTPLANE_HOOK_PROFILE") {
            Ok(v)
                if v.eq_ignore_ascii_case("full")
                    || v.eq_ignore_ascii_case("all")
                    || v.eq_ignore_ascii_case("wide") =>
            {
                HookProfile::Full
            }
            _ => HookProfile::Minimal,
        }
    }

    fn advanced_tracepoints(self) -> bool {
        self == HookProfile::Full
            || std::env::var_os("ACTPLANE_ENABLE_ADVANCED_HOOKS").is_some()
            || std::env::var_os("ACTPLANE_ADVANCED_TRACEPOINTS").is_some()
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct HookBudget {
    features: u32,
    file_write: bool,
    advanced_tracepoints: bool,
    lsm_rule_hooks: bool,
}

impl HookBudget {
    fn from_config(cfg: &CConfig, reserve: HookReserve) -> Self {
        let profile = HookProfile::from_env();
        let mut budget = match profile {
            HookProfile::Minimal => HookBudget {
                features: config_features(cfg),
                file_write: config_has_file_write(cfg),
                advanced_tracepoints: profile.advanced_tracepoints()
                    || reserve.advanced_tracepoints,
                lsm_rule_hooks: reserve.lsm_rule_hooks,
            },
            HookProfile::Full => HookBudget {
                features: config_features(cfg) | ALL_HOOK_FEATURES,
                file_write: true,
                advanced_tracepoints: profile.advanced_tracepoints()
                    || reserve.advanced_tracepoints,
                lsm_rule_hooks: reserve.lsm_rule_hooks,
            },
        };
        budget.features |= reserve.policy_features;
        if reserve.file_flow {
            budget.features |= FEAT_FILE_FLOW;
        }
        if std::env::var_os("ACTPLANE_RESERVE_FILE_FLOW").is_some() {
            budget.features |= FEAT_FILE_FLOW;
        }
        if reserve.file_write_paths {
            budget.file_write = true;
        }
        if reserve.network {
            budget.features |= FEAT_CONNECT | FEAT_RECV;
        }
        if reserve.block_exec {
            budget.features |= FEAT_BLOCK_EXEC;
        }
        if reserve.block_file {
            budget.features |= FEAT_BLOCK_FILE;
        }
        if reserve.block_connect {
            budget.features |= FEAT_BLOCK_CONNECT;
        }
        budget
    }

    fn has_file_flow(self) -> bool {
        self.features & FEAT_FILE_FLOW != 0
    }

    fn has_open_rules(self) -> bool {
        self.features & FEAT_OPEN_RULES != 0
    }

    fn has_file_write(self) -> bool {
        self.file_write
    }

    fn has_write_rules(self) -> bool {
        self.features & FEAT_WRITE_RULES != 0
    }

    fn has_unlink_rules(self) -> bool {
        self.features & FEAT_UNLINK_RULES != 0
    }

    fn has_connect(self) -> bool {
        self.features & FEAT_CONNECT != 0
    }

    fn has_recv(self) -> bool {
        self.features & FEAT_RECV != 0
    }
}

fn tracepoint_needed(spec: &TracepointSpec, budget: HookBudget, legacy: bool) -> bool {
    match spec.need {
        TracepointNeed::Core => true,
        TracepointNeed::CoreExec => false,
        TracepointNeed::ExecArgs => true,
        TracepointNeed::FileOpen => budget.has_file_flow() || budget.has_open_rules(),
        TracepointNeed::FileWritePath => budget.has_file_write() || budget.has_file_flow(),
        TracepointNeed::UnlinkPath => budget.has_unlink_rules() || budget.has_file_flow(),
        TracepointNeed::RenameRuleExit => {
            legacy || (budget.has_write_rules() && !budget.lsm_rule_hooks)
        }
        TracepointNeed::RenameFlowExit => {
            !legacy && budget.has_file_flow() && !budget.has_write_rules()
        }
        TracepointNeed::FdFlow => {
            budget.has_file_flow() || budget.has_connect() || budget.has_recv()
        }
        TracepointNeed::ConnectOrRecv => {
            budget.has_connect()
                || budget.has_recv()
                || (budget.has_file_flow() && budget.advanced_tracepoints)
        }
        TracepointNeed::SendAddr => {
            budget.has_connect() || (budget.has_file_flow() && budget.advanced_tracepoints)
        }
        TracepointNeed::RecvAddr => {
            budget.has_recv() || (budget.has_file_flow() && budget.advanced_tracepoints)
        }
        TracepointNeed::FileIpcAdvanced | TracepointNeed::MmapAdvanced => {
            budget.has_file_flow() && budget.advanced_tracepoints
        }
    }
}

fn lsm_needed(
    name: &str,
    block_exec: bool,
    block_file: bool,
    block_connect: bool,
    recv_flow: bool,
    advanced_hooks: bool,
) -> bool {
    match name {
        "enforce_task_kill" | "enforce_ptrace_access_check" | "enforce_bpf_syscall" => true,
        "enforce_bprm_check_security" => block_exec,
        "enforce_socket_connect" => block_connect,
        "enforce_socket_recvmsg" => recv_flow,
        "enforce_file_permission" => block_file,
        "enforce_mmap_file" | "enforce_file_mprotect" => advanced_hooks && block_file,
        "enforce_file_open"
        | "enforce_file_truncate"
        | "enforce_path_truncate"
        | "enforce_path_unlink"
        | "enforce_path_rmdir"
        | "enforce_path_rename"
        | "enforce_path_mknod"
        | "enforce_path_mkdir"
        | "enforce_path_symlink"
        | "enforce_path_link" => block_file,
        _ => false,
    }
}

fn load_exec_tail_programs(bpf: &mut Ebpf) -> io::Result<()> {
    let mut fds: Vec<(u32, ProgramFd)> = Vec::new();

    for (idx, name) in EXEC_TAIL_PROGS {
        let p: &mut TracePoint = bpf
            .program_mut(name)
            .ok_or_else(|| err(format!("program {name} missing")))?
            .try_into()
            .map_err(|e| err(format!("{name} not a tracepoint: {e}")))?;
        p.load().map_err(|e| err(format!("{name}.load: {e}")))?;
        let fd = p
            .fd()
            .map_err(|e| err(format!("{name}.fd: {e}")))?
            .try_clone()
            .map_err(|e| err(format!("{name}.fd clone: {e}")))?;
        fds.push((*idx, fd));
    }

    let mut exec_tail: ProgramArray<_> = ProgramArray::try_from(
        bpf.map_mut("exec_tail")
            .ok_or_else(|| err("map exec_tail missing"))?,
    )
    .map_err(|e| err(format!("exec_tail: {e}")))?;
    for (idx, fd) in fds {
        exec_tail
            .set(idx, &fd, 0)
            .map_err(|e| err(format!("exec_tail[{idx}]: {e}")))?;
    }
    Ok(())
}

/// True if `bpf` appears in the active LSM list (enables pre-op `block`).
pub fn bpf_lsm_active() -> bool {
    if std::env::var_os("ACTPLANE_FORCE_TRACEPOINT").is_some() {
        return false;
    }
    let mut s = String::new();
    if let Ok(mut f) = std::fs::File::open("/sys/kernel/security/lsm") {
        let _ = f.read_to_string(&mut s);
    }
    s.split(',').any(|x| x.trim() == "bpf")
}

fn err(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::Other, msg.into())
}

/// Compact activation/event correlation digest.  The control plane retains the
/// full SHA-256; this value is not used as an authorization token.
pub fn policy_digest64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn fixed_pattern_hash(pattern: &[u8; PAT]) -> u64 {
    pattern
        .iter()
        .copied()
        .fold(0xcbf29ce484222325u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3)
        })
}

fn packed_exec_identity(rule: &CRule, index: usize) -> &[u8] {
    let width = if rule.cond_kind == C_EXEC_PATHS { 64 } else { 32 };
    let per_slot = PAT / width;
    let offset = (index % per_slot) * width;
    &rule.cond_pat[index / per_slot][offset..offset + width]
}

fn packed_exec_identity_hash(identity: &[u8]) -> u64 {
    identity
        .iter()
        .copied()
        .chain(std::iter::repeat_n(0, PAT - identity.len()))
        .fold(0xcbf29ce484222325u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3)
        })
}

fn packed_exec_stored_hash(rule: &CRule, index: usize) -> u64 {
    if index < MAX_TARGET_SET {
        rule.cond_anchor_ino[index]
    } else {
        rule.cond_anchor_name_hash[index - MAX_TARGET_SET]
    }
}

fn validate_config(cfg: &CConfig) -> io::Result<()> {
    if cfg.n_updates as usize > MAX_UPDATES {
        return Err(err(format!(
            "config declares {} updates, max is {MAX_UPDATES}",
            cfg.n_updates
        )));
    }
    if cfg.n_rules as usize > MAX_RULES {
        return Err(err(format!(
            "config declares {} rules, max is {MAX_RULES}",
            cfg.n_rules
        )));
    }
    for (i, u) in cfg.updates.iter().take(cfg.n_updates as usize).enumerate() {
        if u.op == OP_EXEC && u.m == M_SUFFIX {
            return Err(err(format!("config update[{i}]: suffix exec matches are unsupported; use DSL exec patterns that lower to exact/prefix")));
        }
    }
    for (i, r) in cfg.rules.iter().take(cfg.n_rules as usize).enumerate() {
        if r.op == OP_EXEC && r.m == M_SUFFIX {
            return Err(err(format!("config rule[{i}]: suffix exec matches are unsupported; use DSL exec patterns that lower to exact/prefix")));
        }
        if r.op == OP_EXEC && r.cond_kind == C_TARGET && r.cond_match == M_SUFFIX {
            return Err(err(format!("config rule[{i}]: suffix exec target conditions are unsupported; use exact/prefix exec patterns")));
        }
        let target_set_max = if r.op == OP_EXEC {
            MAX_EXEC_TARGET_SET
        } else {
            MAX_TARGET_SET
        };
        if r.cond_kind == C_TARGET_ONE_OF
            && (!matches!(
                r.op,
                OP_OPEN | OP_WRITE | OP_UNLINK | OP_EXEC | OP_CONNECT | OP_RECV
            ) || r.cond_match != M_EXACT
                || !(2..=target_set_max as u8).contains(&r.cond_count))
        {
            return Err(err(format!(
                "config rule[{i}]: target-one-of condition count exceeds the operation-specific maximum"
            )));
        }
        if r.cond_kind == C_TARGET_ONE_OF
            && matches!(r.op, OP_CONNECT | OP_RECV)
            && r.cond_ipv4_mask[..r.cond_count as usize]
                .iter()
                .any(|mask| *mask != u32::MAX)
        {
            return Err(err(format!(
                "config rule[{i}]: endpoint target-one-of entries must be exact IPv4 targets"
            )));
        }
        if r.cond_kind == C_EXEC_PATHS && (r.op != OP_EXEC || r.m != M_ANY
            || r.effect != EFFECT_BLOCK || r.arg[0] != 0 || r.cond_neg != 0
            || r.cond_match != M_EXACT || !(1..=MAX_EXEC_TARGET_SET as u8).contains(&r.cond_count)) {
            return Err(err(format!("config rule[{i}]: invalid exec-path-in rule")));
        }
        if matches!(r.cond_kind, C_TARGET_ONE_OF | C_EXEC_PATHS) && !matches!(r.op, OP_CONNECT | OP_RECV) {
            let mut hashes = std::collections::BTreeSet::new();
            if r.op == OP_EXEC {
                for index in 0..r.cond_count as usize {
                    let identity = packed_exec_identity(r, index);
                    let value = cstr(identity);
                    let hash = packed_exec_identity_hash(identity);
                    if value.is_empty()
                        || value.len() >= identity.len()
                        || (r.cond_kind == C_EXEC_PATHS && (!value.starts_with('/')
                            || value.split('/').skip(1).any(|s| matches!(s, "" | "." | ".."))
                            || value.contains(['*', '?', '[', ']']) || value.bytes().any(|b| b.is_ascii_control())
                            || identity[value.len()..].iter().any(|&b| b != 0)))
                        || packed_exec_stored_hash(r, index) != hash
                        || !hashes.insert(hash)
                    {
                        return Err(err(format!(
                            "config rule[{i}]: packed exec target-one-of entry[{index}] has an invalid identity or fixed-field hash"
                        )));
                    }
                }
            } else {
                for (index, pattern) in r.cond_pat[..r.cond_count as usize].iter().enumerate() {
                    let value = cstr(pattern);
                    let hash = fixed_pattern_hash(pattern);
                    if value.is_empty()
                        || !value.starts_with('/')
                        || r.cond_anchor_name_hash[index] != hash
                        || !hashes.insert(hash)
                    {
                        return Err(err(format!(
                            "config rule[{i}]: target-one-of entry[{index}] has an invalid identity or fixed-field hash"
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_legacy_config(cfg: &CConfig) -> io::Result<()> {
    if cfg.n_updates as usize > LEGACY_MAX_UPDATES || cfg.n_rules as usize > LEGACY_MAX_RULES {
        return Err(err("Linux 5.10 supports at most 64 updates and 32 rules"));
    }
    let supported = |op, m, arg, domain, pat: &[u8; PAT]| {
        domain == 0
            && arg == 0
            && op <= OP_CONNECT
            && m != M_CONTAINS
            && (op != OP_EXEC || m != M_SUFFIX)
            && (m != M_SUFFIX || pat[16] == 0)
    };
    if cfg.updates[..cfg.n_updates as usize].iter().any(|u| {
        !supported(u.op, u.m, u.arg[0], u.domain_id, &u.target)
            && !(u.op == OP_RECV && supported(OP_CONNECT, u.m, u.arg[0], u.domain_id, &u.target))
    }) {
        return Err(err(
            "Linux 5.10 source matches exceed compatibility limits or use @arg/domains",
        ));
    }
    if cfg.rules[..cfg.n_rules as usize].iter().any(|r| {
        !supported(r.op, r.m, r.arg[0], r.domain_id, &r.target)
            || (r.cond_kind == C_TARGET
                && !supported(r.op, r.cond_match, 0, r.domain_id, &r.cond_pat[0]))
            || matches!(r.cond_kind, C_TARGET_ONE_OF | C_EXEC_PATHS)
            || (r.effect == EFFECT_BLOCK && matches!(r.op, OP_OPEN | OP_WRITE | OP_RECV))
    }) {
        return Err(err(
            "Linux 5.10 rules exclude @arg, recv, file block, contains/long suffix matches, and domains",
        ));
    }
    Ok(())
}

fn group_legacy_config(cfg: &mut CConfig) -> [u32; 4] {
    let class = |op| match op {
        OP_OPEN | OP_WRITE | OP_UNLINK => 0,
        OP_CONNECT | OP_RECV => 1,
        _ => 2,
    };
    let updates = &mut cfg.updates[..cfg.n_updates as usize];
    let rules = &mut cfg.rules[..cfg.n_rules as usize];
    updates.sort_by_key(|item| class(item.op));
    rules.sort_by_key(|item| class(item.op));
    [
        updates.iter().filter(|item| class(item.op) == 0).count() as u32,
        updates.iter().filter(|item| class(item.op) == 1).count() as u32,
        rules.iter().filter(|item| class(item.op) == 0).count() as u32,
        rules.iter().filter(|item| class(item.op) == 1).count() as u32,
    ]
}

fn path_match_features(m: u8) -> u32 {
    match m {
        M_SUFFIX => FEAT_PATH_SUFFIX,
        M_CONTAINS => FEAT_PATH_CONTAINS,
        _ => 0,
    }
}

fn config_features(cfg: &CConfig) -> u32 {
    let mut features = 0;
    for u in cfg
        .updates
        .iter()
        .take((cfg.n_updates as usize).min(MAX_UPDATES))
    {
        if u.op == OP_OPEN || u.op == OP_WRITE || u.op == OP_UNLINK {
            features |= FEAT_FILE_FLOW;
            features |= path_match_features(u.m);
        }
        if u.op == OP_CONNECT {
            features |= FEAT_CONNECT;
        }
        if u.op == OP_RECV {
            features |= FEAT_RECV;
        }
    }
    for r in cfg.rules.iter().take((cfg.n_rules as usize).min(MAX_RULES)) {
        if r.cond_kind == C_EXEC_PATHS {
            features |= FEAT_EXEC_PATHS;
        }
        if r.effect == EFFECT_BLOCK {
            if r.op == OP_EXEC && r.arg[0] == 0 {
                features |= FEAT_BLOCK_EXEC;
            }
            if r.op == OP_OPEN || r.op == OP_WRITE || r.op == OP_UNLINK {
                features |= FEAT_BLOCK_FILE;
            }
            if r.op == OP_CONNECT {
                features |= FEAT_BLOCK_CONNECT;
            }
        }
        if r.op == OP_OPEN {
            features |= FEAT_OPEN_RULES | path_match_features(r.m);
            if r.cond_kind == C_TARGET {
                features |= path_match_features(r.cond_match);
            }
        }
        if r.op == OP_WRITE || r.op == OP_UNLINK {
            // A write/unlink sink rule can be enforced directly by BPF-LSM and
            // does not by itself require the heavier file-source propagation
            // tracepoints. Source updates still set FEAT_FILE_FLOW above.
            features |= if r.op == OP_UNLINK {
                FEAT_UNLINK_RULES
            } else {
                FEAT_WRITE_RULES
            } | path_match_features(r.m);
            if r.cond_kind == C_TARGET {
                features |= path_match_features(r.cond_match);
            }
        }
        if r.op == OP_CONNECT {
            features |= FEAT_CONNECT;
        }
        if r.op == OP_RECV {
            features |= FEAT_RECV;
        }
    }
    features
}

fn config_has_file_write(cfg: &CConfig) -> bool {
    cfg.updates
        .iter()
        .take((cfg.n_updates as usize).min(MAX_UPDATES))
        .any(|u| u.op == OP_WRITE)
        || cfg
            .rules
            .iter()
            .take((cfg.n_rules as usize).min(MAX_RULES))
            .any(|r| r.op == OP_WRITE)
}

fn validate_supported_features(cfg: &CConfig, supported: u32, context: &str) -> io::Result<()> {
    let needed = config_features(cfg);
    let missing = needed & !supported;
    if missing == 0 {
        return Ok(());
    }
    Err(err(feature_gate_error(context, needed, supported, missing)))
}

fn feature_gate_error(context: &str, needed: u32, supported: u32, missing: u32) -> String {
    let mut names = Vec::new();
    if missing & FEAT_EXEC_PATHS != 0 {
        names.push("resolved executable path exceptions");
    }
    if missing & FEAT_PATH_CONTAINS != 0 {
        names.push("path contains matches");
    }
    if missing & FEAT_PATH_SUFFIX != 0 {
        names.push("path suffix matches");
    }
    if missing & FEAT_OPEN_RULES != 0 {
        names.push("open sink rules");
    }
    if missing & FEAT_WRITE_RULES != 0 {
        names.push("write sink rules");
    }
    if missing & FEAT_UNLINK_RULES != 0 {
        names.push("unlink sink rules");
    }
    if missing & FEAT_CONNECT != 0 {
        names.push("connect rules or sources");
    }
    if missing & FEAT_RECV != 0 {
        names.push("recv rules or sources");
    }
    if missing & FEAT_FILE_FLOW != 0 {
        names.push("file source or sink hooks");
    }
    if missing & FEAT_BLOCK_EXEC != 0 {
        names.push("exec block hooks");
    }
    if missing & FEAT_BLOCK_FILE != 0 {
        names.push("file block hooks");
    }
    if missing & FEAT_BLOCK_CONNECT != 0 {
        names.push("connect block hooks");
    }
    let mut hints = Vec::new();
    hints.push(
        "runtime policy deltas cannot attach new hooks or enable new matcher classes after load; restart the engine with a profile or policy that enables them",
    );
    if missing
        & (FEAT_FILE_FLOW
            | FEAT_CONNECT
            | FEAT_RECV
            | FEAT_BLOCK_EXEC
            | FEAT_BLOCK_FILE
            | FEAT_BLOCK_CONNECT)
        != 0
    {
        hints.push(
            "for broad future deltas, start with ACTPLANE_HOOK_PROFILE=full; standalone file-flow users may set ACTPLANE_RESERVE_FILE_FLOW=1, and MCP/watch/child-run already reserve file-flow",
        );
    }
    if missing
        & (FEAT_OPEN_RULES
            | FEAT_WRITE_RULES
            | FEAT_UNLINK_RULES
            | FEAT_PATH_CONTAINS
            | FEAT_PATH_SUFFIX)
        != 0
    {
        hints.push(
            "file sink rule classes and path contains/suffix matcher classes require the engine to be loaded with those policy features; the pinned singleton reserves hooks for future deltas but not expensive file sink matcher classes",
        );
    }
    if missing & (FEAT_BLOCK_EXEC | FEAT_BLOCK_FILE | FEAT_BLOCK_CONNECT) != 0 {
        hints.push(
            "block deltas require matching BPF-LSM hooks in the loaded engine profile and an active bpf LSM; argv-token block exec is not a pre-exec block",
        );
    }
    if missing & (FEAT_CONNECT | FEAT_RECV) != 0 {
        hints.push("network deltas require network hooks in the loaded engine profile");
    }
    format!(
        "{context} requires features not enabled when the eBPF engine was loaded: {}. {}. needed=0x{needed:x}, supported=0x{supported:x}, missing=0x{missing:x}",
        names.join(", "),
        hints.join("; ")
    )
}

#[allow(dead_code)]
struct Loader {
    bpf: Ebpf,
    enforce: bool,
    policy_features: u32,
}

pub struct CompatibilityLoader(Loader);

#[derive(Debug)]
pub struct PinnedEngine {
    paths: PinnedEnginePaths,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct HookReserve {
    file_flow: bool,
    file_write_paths: bool,
    network: bool,
    block_exec: bool,
    block_file: bool,
    block_connect: bool,
    advanced_tracepoints: bool,
    lsm_rule_hooks: bool,
    policy_features: u32,
}

impl HookReserve {
    #[cfg(test)]
    fn runtime_file_delta() -> Self {
        HookReserve {
            file_flow: true,
            ..HookReserve::default()
        }
    }

    fn full_profile() -> Self {
        HookReserve {
            file_flow: true,
            file_write_paths: true,
            network: true,
            block_exec: true,
            block_file: true,
            block_connect: true,
            advanced_tracepoints: true,
            lsm_rule_hooks: false,
            policy_features: PINNED_POLICY_FEATURES,
        }
    }

    fn full_profile_for_policies(policy_blobs: &[&[u8]]) -> io::Result<Self> {
        let mut reserve = Self::full_profile();
        for blob in policy_blobs {
            let cfg = config_from_blob(blob, "singleton policy reservation")?;
            reserve.policy_features |= config_features(&cfg);
            reserve.file_write_paths |= config_has_file_write(&cfg);
        }
        Ok(reserve)
    }

    /// Reserve the V1 immutable-snapshot surface without the verifier-heavy
    /// mmap/mprotect and advanced IPC propagation hooks. Snapshot policies may
    /// use the basic open/read/write tracepoints for file sources, propagation,
    /// and `since write` invalidation. The advanced mmap/IPC hook family remains
    /// an explicit, separately loaded capability.
    fn snapshot_profile_for_policies(policy_blobs: &[&[u8]]) -> io::Result<Self> {
        let reserve_all_basic_hooks = policy_blobs.is_empty();
        let mut reserve = HookReserve {
            file_flow: false,
            file_write_paths: false,
            network: reserve_all_basic_hooks,
            block_exec: reserve_all_basic_hooks,
            block_file: reserve_all_basic_hooks,
            block_connect: reserve_all_basic_hooks,
            advanced_tracepoints: false,
            lsm_rule_hooks: true,
            // V1 deliberately reserves exact/prefix path matching only. Path
            // suffix/contains snapshots require a maintenance reload with a
            // verifier-accepted matcher profile and are rejected at stage.
            policy_features: if reserve_all_basic_hooks {
                (ALL_HOOK_FEATURES & !FEAT_FILE_FLOW)
                    | FEAT_OPEN_RULES
                    | FEAT_WRITE_RULES
                    | FEAT_UNLINK_RULES
            } else {
                0
            },
        };
        for blob in policy_blobs {
            let cfg = config_from_blob(blob, "snapshot policy reservation")?;
            let features = config_features(&cfg);
            if features & (FEAT_PATH_SUFFIX | FEAT_PATH_CONTAINS) != 0 {
                return Err(err(
                    "V1 immutable snapshots support exact/prefix open/read, write/create/rename, unlink/rmdir/rename-away, exec, network enforcement, and basic file propagation; standalone pathname truncate and path suffix/contains require a maintenance engine upgrade",
                ));
            }
            reserve.file_flow |= features & FEAT_FILE_FLOW != 0;
            reserve.file_write_paths |= config_has_file_write(&cfg);
            // Snapshot file rules of every effect are evaluated by the LSM
            // path. KILL/NOTIFY must reserve those hooks too; otherwise open
            // rules fall back to the verifier-heavy tracepoint matcher and
            // unlink rules have no authoritative pathname anchor.
            reserve.block_file |=
                features & (FEAT_OPEN_RULES | FEAT_WRITE_RULES | FEAT_UNLINK_RULES) != 0;
            reserve.policy_features |= features;
        }
        Ok(reserve)
    }
}

fn config_from_blob(config_blob: &[u8], context: &str) -> io::Result<Box<CConfig>> {
    if config_blob.len() != std::mem::size_of::<CConfig>() {
        return Err(err(format!(
            "{context} config size mismatch: got {}, expected {}",
            config_blob.len(),
            std::mem::size_of::<CConfig>()
        )));
    }
    let cfg = boxed_config_from_bytes(config_blob);
    validate_config(&cfg)?;
    Ok(cfg)
}

fn padded_path_hash(value: &[u8], context: &str) -> io::Result<u64> {
    let mut buf = [0u8; PAT];
    if value.is_empty() || value.len() >= PAT || value.contains(&0) {
        return Err(err(format!(
            "{context} is empty, contains NUL, or exceeds {} bytes",
            PAT - 1
        )));
    }
    buf[..value.len()].copy_from_slice(value);
    Ok(buf.into_iter().fold(0xcbf29ce484222325u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3)
    }))
}

#[cfg(target_os = "linux")]
fn kernel_device_id(user_dev: u64, context: &str) -> io::Result<u32> {
    let dev = user_dev as libc::dev_t;
    let major = libc::major(dev) as u64;
    let minor = libc::minor(dev) as u64;
    if major >= 1 << 12 || minor >= 1 << 20 {
        return Err(err(format!(
            "{context} device number {major}:{minor} exceeds Linux dev_t encoding"
        )));
    }
    Ok(((major << 20) | minor) as u32)
}

#[cfg(all(target_family = "unix", not(target_os = "linux")))]
fn kernel_device_id(user_dev: u64, context: &str) -> io::Result<u32> {
    user_dev
        .try_into()
        .map_err(|_| err(format!("{context} device number exceeds u32")))
}

#[cfg(target_family = "unix")]
fn materialize_path_anchor(
    pattern: &[u8; PAT],
    matcher: u8,
    context: &str,
) -> io::Result<(u64, u32, u8, u64)> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    if matcher == M_ANY {
        return Ok((0, 0, PATH_ANCHOR_ANY, 0));
    }
    let text = cstr(pattern);
    let path = Path::new(&text);
    if !path.is_absolute() {
        return Err(err(format!(
            "{context} must be an absolute path for V1 unlink enforcement: {text:?}"
        )));
    }
    if matcher == M_EXACT {
        let parent = path.parent().ok_or_else(|| {
            err(format!(
                "{context} has no parent directory for exact unlink matching: {text:?}"
            ))
        })?;
        let name = path.file_name().ok_or_else(|| {
            err(format!(
                "{context} has no final component for exact unlink matching: {text:?}"
            ))
        })?;
        let metadata = std::fs::metadata(parent).map_err(|e| {
            err(format!(
                "resolve {context} parent {} for unlink anchor: {e}",
                parent.display()
            ))
        })?;
        if !metadata.is_dir() {
            return Err(err(format!(
                "{context} parent is not a directory: {}",
                parent.display()
            )));
        }
        return Ok((
            metadata.ino(),
            kernel_device_id(metadata.dev(), context)?,
            PATH_ANCHOR_EXACT_PARENT,
            padded_path_hash(name.as_bytes(), context)?,
        ));
    }
    if matcher == M_PREFIX {
        if text == "/" {
            return Ok((0, 0, PATH_ANCHOR_ANY, 0));
        }
        if !text.ends_with('/') {
            return Err(err(format!(
                "{context} prefix must denote a directory tree ending in '/': {text:?}"
            )));
        }
        let root = Path::new(text.trim_end_matches('/'));
        let metadata = std::fs::metadata(root).map_err(|e| {
            err(format!(
                "resolve {context} directory {} for unlink anchor: {e}",
                root.display()
            ))
        })?;
        if !metadata.is_dir() {
            return Err(err(format!(
                "{context} prefix is not a directory: {}",
                root.display()
            )));
        }
        return Ok((
            metadata.ino(),
            kernel_device_id(metadata.dev(), context)?,
            PATH_ANCHOR_PREFIX_ROOT,
            0,
        ));
    }
    Err(err(format!(
        "{context} matcher {matcher} is unsupported for V1 unlink enforcement"
    )))
}

#[cfg(not(target_family = "unix"))]
fn materialize_path_anchor(
    _pattern: &[u8; PAT],
    _matcher: u8,
    context: &str,
) -> io::Result<(u64, u32, u8, u64)> {
    Err(err(format!(
        "{context} requires a Unix filesystem for V1 path-mutation enforcement"
    )))
}

fn materialize_v1_unlink_rule(rule: &mut CRule, context: &str) -> io::Result<()> {
    if rule.op != OP_UNLINK {
        return Ok(());
    }
    let (ino, dev, kind, name_hash) = materialize_path_anchor(&rule.target, rule.m, context)?;
    rule.path_anchor_ino = ino;
    rule.path_anchor_dev = dev;
    rule.path_anchor_kind = kind;
    rule.path_anchor_name_hash = name_hash;
    if rule.cond_kind == C_TARGET {
        let (cond_ino, cond_dev, cond_kind, cond_name_hash) = materialize_path_anchor(
            &rule.cond_pat[0],
            rule.cond_match,
            &format!("{context} unless-target"),
        )?;
        rule.cond_anchor_ino[0] = cond_ino;
        rule.cond_anchor_dev[0] = cond_dev;
        rule.cond_anchor_kind[0] = cond_kind;
        rule.cond_anchor_name_hash[0] = cond_name_hash;
    }
    if rule.cond_kind == C_TARGET_ONE_OF {
        for index in 0..rule.cond_count as usize {
            let (cond_ino, cond_dev, cond_kind, cond_name_hash) = materialize_path_anchor(
                &rule.cond_pat[index],
                M_EXACT,
                &format!("{context} target-one-of[{index}]"),
            )?;
            rule.cond_anchor_ino[index] = cond_ino;
            rule.cond_anchor_dev[index] = cond_dev;
            rule.cond_anchor_kind[index] = cond_kind;
            rule.cond_anchor_name_hash[index] = cond_name_hash;
        }
    }
    Ok(())
}

fn materialize_v1_open_write_rule(rule: &mut CRule, context: &str) -> io::Result<()> {
    if !matches!(rule.op, OP_OPEN | OP_WRITE) {
        return Ok(());
    }
    if cstr(&rule.target).starts_with('/') {
        let (ino, dev, kind, name_hash) = materialize_path_anchor(&rule.target, rule.m, context)?;
        rule.path_anchor_ino = ino;
        rule.path_anchor_dev = dev;
        rule.path_anchor_kind = kind;
        rule.path_anchor_name_hash = name_hash;
    }
    if rule.cond_kind == C_TARGET && cstr(&rule.cond_pat[0]).starts_with('/') {
        let (cond_ino, cond_dev, cond_kind, cond_name_hash) = materialize_path_anchor(
            &rule.cond_pat[0],
            rule.cond_match,
            &format!("{context} unless-target"),
        )?;
        rule.cond_anchor_ino[0] = cond_ino;
        rule.cond_anchor_dev[0] = cond_dev;
        rule.cond_anchor_kind[0] = cond_kind;
        rule.cond_anchor_name_hash[0] = cond_name_hash;
    }
    if rule.cond_kind == C_TARGET_ONE_OF {
        if !(2..=MAX_TARGET_SET as u8).contains(&rule.cond_count) {
            return Err(err(format!(
                "{context}: target-one-of requires 2..{MAX_TARGET_SET} condition paths"
            )));
        }
        for index in 0..rule.cond_count as usize {
            let condition = cstr(&rule.cond_pat[index]);
            if !condition.starts_with('/') {
                return Err(err(format!(
                    "{context}: target-one-of condition must be an absolute path"
                )));
            }
            let (cond_ino, cond_dev, cond_kind, cond_name_hash) = materialize_path_anchor(
                &rule.cond_pat[index],
                M_EXACT,
                &format!("{context} target-one-of[{index}]"),
            )?;
            rule.cond_anchor_ino[index] = cond_ino;
            rule.cond_anchor_dev[index] = cond_dev;
            rule.cond_anchor_kind[index] = cond_kind;
            rule.cond_anchor_name_hash[index] = cond_name_hash;
        }
    }
    Ok(())
}

fn materialize_v1_file_rule(rule: &mut CRule, context: &str) -> io::Result<()> {
    materialize_v1_unlink_rule(rule, context)?;
    materialize_v1_open_write_rule(rule, context)
}

fn empty_config_blob() -> Vec<u8> {
    let cfg = boxed_config_zeroed();
    unsafe {
        std::slice::from_raw_parts(
            cfg.as_ref() as *const CConfig as *const u8,
            std::mem::size_of::<CConfig>(),
        )
        .to_vec()
    }
}

impl PinnedEngine {
    /// Open the host singleton, installing the default future-hook profile if absent.
    pub fn open_or_install_singleton() -> io::Result<Self> {
        Self::open_or_install_singleton_for_policies(&[])
    }

    /// Open or install the singleton while reserving every matcher and hook
    /// class required by policies that will be appended immediately after
    /// startup. The policies are validated here but remain domain-local; the
    /// singleton itself is still created with an empty global policy table.
    pub fn open_or_install_singleton_for_policies(policy_blobs: &[&[u8]]) -> io::Result<Self> {
        if legacy_kernel_required() {
            return Err(err(
                "the pinned singleton engine requires Linux 6.1 or newer; on Linux 5.10-6.0 use `actplane run` with a static compatibility policy",
            ));
        }
        let reserve = HookReserve::snapshot_profile_for_policies(policy_blobs)?;
        let paths = PinnedEnginePaths::from_env();
        if pinned_engine_present(&paths)? {
            validate_pinned_engine_support(&paths, policy_blobs)?;
            return Ok(Self { paths });
        }

        match Loader::load_with_pinned_layout(&empty_config_blob(), reserve, paths.clone()) {
            Ok(installer) => {
                drop(installer);
                if pinned_engine_present(&paths)? {
                    validate_pinned_engine_support(&paths, policy_blobs)?;
                    Ok(Self { paths })
                } else {
                    Err(err(format!(
                        "pinned ActPlane engine missing after install at {}",
                        paths.root.display()
                    )))
                }
            }
            Err(e) => {
                if pinned_engine_present(&paths)? {
                    validate_pinned_engine_support(&paths, policy_blobs)?;
                    Ok(Self { paths })
                } else {
                    Err(e)
                }
            }
        }
    }

    pub fn try_lock_runtime(&self) -> io::Result<std::fs::File> {
        let file = open_runtime_lock()?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
                return Err(err(
                    "another ActPlane runtime is already draining singleton events",
                ));
            }
            return Err(e);
        }
        Ok(file)
    }

    pub fn protect_pid(&self, pid: i32) -> io::Result<()> {
        if pid <= 0 {
            return Err(err("protected pid must be positive"));
        }
        let mut protected: HashMap<_, i32, u32> =
            pinned_hash_map(&self.paths, "te_protected_pids")?;
        protected
            .insert(pid, 1, 0)
            .map_err(|e| err(format!("protect pid {pid}: {e}")))?;
        Ok(())
    }

    pub fn reload_handle(&self) -> io::Result<ReloadHandle> {
        Ok(ReloadHandle {
            cap_req_fd: dup_pinned_map_fd(&self.paths, "cap_req")?,
            cap_task_fd: dup_pinned_map_fd(&self.paths, "cap_task")?,
            cap_pid_alias_fd: dup_pinned_map_fd(&self.paths, "cap_pid_alias")?,
            cap_pidns_config_fd: dup_pinned_map_fd(&self.paths, "cap_pidns_config")?,
            cap_state_fd: dup_pinned_map_fd(&self.paths, "cap_state")?,
            cap_policy_fd: dup_pinned_map_fd(&self.paths, "cap_policy")?,
            cap_stats_fd: dup_pinned_map_fd(&self.paths, "cap_stats")?,
            cap_snapshot_status_fd: dup_pinned_map_fd(&self.paths, "cap_snapshot_status")?,
            ts_counts_fd: dup_pinned_map_fd(&self.paths, "ts_counts")?,
            snapshot_updates_fd: dup_pinned_map_fd(&self.paths, "te_snapshot_updates")?,
            snapshot_rules_fd: dup_pinned_map_fd(&self.paths, "te_snapshot_rules")?,
            staged_snapshots_fd: dup_pinned_map_fd(&self.paths, "te_staged_snapshots")?,
            active_snapshots_fd: dup_pinned_map_fd(&self.paths, "te_active_snapshots")?,
            staged_rule_patches_fd: dup_pinned_map_fd(&self.paths, "te_staged_rule_patches")?,
            active_rule_patches_fd: dup_pinned_map_fd(&self.paths, "te_active_rule_patches")?,
            active_rule_patch_masks_fd: dup_pinned_map_fd(
                &self.paths,
                "te_active_rule_patch_masks",
            )?,
            snapshot_stats_fd: dup_pinned_map_fd(&self.paths, "te_snapshot_stats")?,
            append_lock: Mutex::new(()),
            append_lock_file: Some(open_append_lock()?),
            policy_features: pinned_engine_policy_features(&self.paths)?,
        })
    }

    pub fn domain_handle(&self) -> io::Result<DomainHandle> {
        Ok(DomainHandle {
            cap_task_fd: dup_pinned_map_fd(&self.paths, "cap_task")?,
            cap_state_fd: dup_pinned_map_fd(&self.paths, "cap_state")?,
            ts_proc_domains_fd: dup_pinned_map_fd(&self.paths, "ts_proc_domains")?,
            ts_root_fd: dup_pinned_map_fd(&self.paths, "ts_root")?,
        })
    }

    fn seed_global_proc_state(&self, pid: i32, label: u64) -> io::Result<()> {
        if pid <= 0 || label == 0 {
            return Err(err("pid and label must both be set"));
        }
        let mut proc: HashMap<_, i32, ProcState> = pinned_hash_map(&self.paths, "ts_proc")?;
        proc.insert(
            pid,
            ProcState {
                labels: label,
                lin_gates: 0,
            },
            0,
        )
        .map_err(|e| err(format!("seed ts_proc: {e}")))?;

        let mut root: HashMap<_, i32, i32> = pinned_hash_map(&self.paths, "ts_root")?;
        root.insert(pid, pid, 0)
            .map_err(|e| err(format!("seed ts_root: {e}")))?;
        Ok(())
    }

    pub fn seed_label_in_domain(&self, pid: i32, domain_id: u32, label: u64) -> io::Result<()> {
        self.seed_global_proc_state(pid, label)?;
        self.bind_state(
            pid,
            domain_id,
            CapState {
                scope_id: 1,
                labels: label,
                authority_mask: AUTH_BIND_RULE
                    | AUTH_NARROW_SCOPE
                    | AUTH_ADD_LABEL
                    | AUTH_REQUIRE_GATE
                    | AUTH_DECLASSIFY
                    | AUTH_DELEGATE
                    | AUTH_REPLACE_SNAPSHOT
                    | AUTH_PATCH_RULE,
                target_mask: TARGET_SELF | TARGET_CHILD,
                gate_mask: u64::MAX,
                label_mask: u64::MAX,
                ..CapState::default()
            },
        )?;
        Ok(())
    }

    pub fn bind_state(&self, pid: i32, target_id: u32, state: CapState) -> io::Result<()> {
        if pid <= 0 || target_id == 0 {
            return Err(err("pid and target id must both be set"));
        }
        {
            let mut states: HashMap<_, u32, CapState> = pinned_hash_map(&self.paths, "cap_state")?;
            upsert_cap_state(&mut states, target_id, state)?;
        }
        {
            let mut proc: HashMap<_, PidDomainKey, ProcState> =
                pinned_hash_map(&self.paths, "ts_proc_domains")?;
            proc.insert(
                PidDomainKey {
                    pid,
                    domain_id: target_id,
                },
                ProcState {
                    labels: 0,
                    lin_gates: 0,
                },
                0,
            )
            .map_err(|e| err(format!("bind ts_proc_domains: {e}")))?;
        }
        {
            let mut pid_map: HashMap<_, i32, u32> = pinned_hash_map(&self.paths, "cap_task")?;
            pid_map
                .insert(pid, target_id, 0)
                .map_err(|e| err(format!("seed cap_task: {e}")))?;
        }
        Ok(())
    }

    pub fn unbind_pid_from_domain(&self, pid: i32, domain_id: u32) -> io::Result<()> {
        let mut tasks: HashMap<_, i32, u32> = pinned_hash_map(&self.paths, "cap_task")?;
        ignore_missing_remove(tasks.remove(&pid), "remove cap_task")?;
        let mut proc: HashMap<_, PidDomainKey, ProcState> =
            pinned_hash_map(&self.paths, "ts_proc_domains")?;
        ignore_missing_remove(
            proc.remove(&PidDomainKey { pid, domain_id }),
            "remove ts_proc_domains",
        )
    }

    pub fn run(&self, stop: &AtomicBool, mut on: impl FnMut(Violation)) -> io::Result<()> {
        let data = pinned_map_data(&self.paths, "rb")?;
        let mut ring =
            RingBuf::try_from(Map::RingBuf(data)).map_err(|e| err(format!("pinned rb: {e}")))?;
        let fd = ring.as_raw_fd();

        while !stop.load(Ordering::Relaxed) {
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let r = unsafe { libc::poll(&mut pfd, 1, 100) };
            if r < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            while let Some(item) = ring.next() {
                let bytes: &[u8] = &item;
                if bytes.len() < std::mem::size_of::<Event>() {
                    continue;
                }
                let e: Event = unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const Event) };
                if e.etype != EVENT_TYPE_TAINT_VIOLATION {
                    continue;
                }
                on(decode(&e));
            }
        }
        Ok(())
    }
}

#[allow(dead_code)]
impl Loader {
    /// `config_blob` is the raw `struct taint_config` produced by the collector.
    pub fn load(config_blob: &[u8]) -> io::Result<Self> {
        Self::load_with_hook_reserve(config_blob, HookReserve::default())
    }

    fn load_legacy(config_blob: &[u8]) -> io::Result<Self> {
        Self::load_inner(config_blob, HookReserve::default(), None, true)
    }

    /// Load the engine with an explicit hook profile for later runtime deltas.
    /// This does not enable file sink rule matching or expensive path matchers
    /// unless the policy used to load the engine requires them.
    pub fn load_with_hook_reserve(
        config_blob: &[u8],
        hook_reserve: HookReserve,
    ) -> io::Result<Self> {
        Self::load_inner(config_blob, hook_reserve, None, false)
    }

    fn load_with_pinned_layout(
        config_blob: &[u8],
        hook_reserve: HookReserve,
        paths: PinnedEnginePaths,
    ) -> io::Result<Self> {
        Self::load_inner(config_blob, hook_reserve, Some(paths), false)
    }

    fn load_inner(
        config_blob: &[u8],
        hook_reserve: HookReserve,
        pin_paths: Option<PinnedEnginePaths>,
        legacy: bool,
    ) -> io::Result<Self> {
        // Owned, aligned copy so we can borrow fields for override_global.
        let mut cfg = config_from_blob(config_blob, "engine load")?;
        let mut groups = [0; 4];
        if legacy {
            if running_kernel_version().is_some_and(|version| version < (5, 10)) {
                return Err(err("ActPlane requires Linux 5.10 or newer"));
            }
            validate_legacy_config(&cfg)?;
            raise_legacy_memlock_limit()?;
            groups = group_legacy_config(&mut cfg);
        } else {
            for index in 0..cfg.n_rules as usize {
                materialize_v1_file_rule(&mut cfg.rules[index], &format!("engine rule[{index}]"))?;
            }
        }

        let enforce = bpf_lsm_active();
        if !enforce && (config_features(&cfg) | hook_reserve.policy_features) & FEAT_EXEC_PATHS != 0 {
            return Err(err("exec-path-in requires active BPF LSM enforcement"));
        }
        if hook_reserve.lsm_rule_hooks && !enforce {
            return Err(err(
                "V1 immutable snapshot enforcement requires an active BPF LSM; tracepoint-only engines remain append-only",
            ));
        }
        let enforce_mode: u32 = if enforce { 1 } else { 0 };
        let mut hook_budget = HookBudget::from_config(&cfg, hook_reserve);
        if enforce && hook_budget.features & FEAT_BLOCK_FILE != 0 {
            hook_budget.lsm_rule_hooks = true;
        }
        let policy_features = hook_budget.features;
        let snapshot_lsm_mode: u32 = hook_budget.lsm_rule_hooks.into();
        if let Some(paths) = pin_paths.as_ref() {
            ensure_pinned_engine_dirs(paths)?;
            if pinned_engine_present(paths)? {
                return Err(err(format!(
                    "ActPlane pinned engine already exists at {}; open pinned objects instead of loading another engine",
                    paths.root.display()
                )));
            }
        }

        let mut loader = EbpfLoader::new();
        loader
            .allow_unsupported_maps()
            .override_global("enforce_mode", &enforce_mode, true)
            .override_global("policy_features", &policy_features, true)
            .override_global("snapshot_lsm_mode", &snapshot_lsm_mode, true);
        if legacy {
            loader
                .override_global("legacy_n_rules", &cfg.n_rules, true)
                .override_global("legacy_n_updates", &cfg.n_updates, true)
                .override_global("legacy_n_file_updates", &groups[0], true)
                .override_global("legacy_n_net_updates", &groups[1], true)
                .override_global("legacy_n_file_rules", &groups[2], true)
                .override_global("legacy_n_net_rules", &groups[3], true);
        }
        let mut bpf = loader
            .load(if legacy {
                legacy_object_bytes()
            } else {
                object_bytes()
            })
            .map_err(|e| err(format!("Ebpf::load: {e}")))?;

        // Populate writable array maps for updates and rules.
        populate_update_map(&mut bpf, &cfg)?;
        populate_rule_map(&mut bpf, &cfg)?;
        populate_policy_mask_map(&mut bpf, &cfg)?;

        // Loop counts in a (non-frozen) map so the verifier analyzes each
        // bpf_loop callback once. Slots: 0=rules 1=updates 5=labels.
        {
            let mut counts: Array<_, u32> = Array::try_from(
                bpf.map_mut("ts_counts")
                    .ok_or_else(|| err("map ts_counts missing"))?,
            )
            .map_err(|e| err(format!("ts_counts: {e}")))?;
            let vals = [cfg.n_rules, cfg.n_updates, 0, 0, 0, MAX_TAINT_LABELS as u32];
            for (i, v) in vals.iter().enumerate() {
                counts
                    .set(i as u32, *v, 0)
                    .map_err(|e| err(format!("ts_counts[{i}]: {e}")))?;
            }
        }
        {
            let mut metadata: Array<_, u32> = Array::try_from(
                bpf.map_mut("te_engine_meta")
                    .ok_or_else(|| err("map te_engine_meta missing"))?,
            )
            .map_err(|e| err(format!("te_engine_meta: {e}")))?;
            metadata
                .set(ENGINE_META_POLICY_FEATURES_SLOT, policy_features, 0)
                .map_err(|e| err(format!("te_engine_meta[policy_features]: {e}")))?;
        }
        let has_recv = hook_budget.has_recv();
        let has_block_exec = hook_budget.features & FEAT_BLOCK_EXEC != 0;
        let has_block_file = hook_budget.features & FEAT_BLOCK_FILE != 0;
        let has_block_connect = hook_budget.features & FEAT_BLOCK_CONNECT != 0;

        load_exec_tail_programs(&mut bpf)?;
        let mut pending_links: Vec<(String, FdLink)> = Vec::new();

        // Attach only the tracepoints required by this loaded hook set, then LSM
        // programs only when BPF LSM is active.
        for spec in TRACEPOINTS {
            if !tracepoint_needed(spec, hook_budget, legacy) {
                continue;
            }
            let p: &mut TracePoint = bpf
                .program_mut(spec.name)
                .ok_or_else(|| err(format!("program {} missing", spec.name)))?
                .try_into()
                .map_err(|e| err(format!("{} not a tracepoint: {e}", spec.name)))?;
            p.load()
                .map_err(|e| err(format!("{}.load: {e}", spec.name)))?;
            let link_id = p
                .attach(spec.category, spec.event)
                .map_err(|e| err(format!("{}.attach: {e}", spec.name)))?;
            if pin_paths.is_some() {
                let link = p
                    .take_link(link_id)
                    .map_err(|e| err(format!("{}.take_link: {e}", spec.name)))?;
                let fd_link: FdLink = link.try_into().map_err(|e| {
                    err(format!(
                        "{} tracepoint link is not pinnable as an fd link: {e}",
                        spec.name
                    ))
                })?;
                pending_links.push((spec.name.to_string(), fd_link));
            }
        }
        if enforce {
            let btf = Btf::from_sys_fs().map_err(|e| err(format!("btf: {e}")))?;
            for (name, hook) in LSM_PROGS {
                // This kernel does not permit bpf_d_path from path_truncate.
                // Rename uses materialized parent/prefix identity anchors and
                // therefore does not call bpf_d_path from path_rename.
                if *name == "enforce_path_truncate" {
                    continue;
                }
                if !lsm_needed(
                    name,
                    has_block_exec,
                    has_block_file,
                    has_block_connect,
                    has_recv,
                    hook_budget.advanced_tracepoints,
                ) {
                    continue;
                }
                let p: &mut Lsm = bpf
                    .program_mut(name)
                    .ok_or_else(|| err(format!("program {name} missing")))?
                    .try_into()
                    .map_err(|e| err(format!("{name} not an lsm: {e}")))?;
                p.load(hook, &btf)
                    .map_err(|e| err(format!("{name}.load: {e}")))?;
                let link_id = p.attach().map_err(|e| err(format!("{name}.attach: {e}")))?;
                if pin_paths.is_some() {
                    let link = p
                        .take_link(link_id)
                        .map_err(|e| err(format!("{name}.take_link: {e}")))?;
                    let fd_link: FdLink = link.into();
                    pending_links.push((name.to_string(), fd_link));
                }
            }
        }

        if let Some(paths) = pin_paths.as_ref() {
            let mut created = Vec::new();
            let pin_result = (|| -> io::Result<()> {
                pin_loaded_maps(&bpf, paths, &mut created)?;
                pin_pending_links(paths, pending_links, &mut created)
            })();
            match pin_result {
                Ok(()) => {}
                Err(e) => {
                    for path in created.iter().rev() {
                        let _ = std::fs::remove_file(path);
                    }
                    return Err(e);
                }
            }
        }

        let loader = Loader {
            bpf,
            enforce,
            policy_features,
        };
        Ok(loader)
    }

    pub fn enforce_mode(&self) -> bool {
        self.enforce
    }

    /// Mark a loader/control process as protected from subjects that are
    /// already bound to an ActPlane runtime domain. Host processes outside a
    /// domain are not denied, including root/admin unload paths.
    pub fn protect_pid(&mut self, pid: i32) -> io::Result<()> {
        if pid <= 0 {
            return Err(err("protected pid must be positive"));
        }
        let mut protected: HashMap<_, i32, u32> = HashMap::try_from(
            self.bpf
                .map_mut("te_protected_pids")
                .ok_or_else(|| err("te_protected_pids missing"))?,
        )
        .map_err(|e| err(format!("te_protected_pids: {e}")))?;
        protected
            .insert(pid, 1, 0)
            .map_err(|e| err(format!("protect pid {pid}: {e}")))?;
        Ok(())
    }

    /// Create a `ReloadHandle` that can append runtime policy deltas.
    pub fn reload_handle(&self) -> io::Result<ReloadHandle> {
        let map = self
            .bpf
            .map("cap_req")
            .ok_or_else(|| err("cap_req missing"))?;
        let map_data = match map {
            Map::Unsupported(data) => data,
            _ => return Err(err("cap_req is not a user ringbuf map")),
        };
        let raw = map_data.fd().as_fd().as_raw_fd();
        let dup = dup_cloexec_fd(raw)?;
        Ok(ReloadHandle {
            cap_req_fd: dup,
            cap_task_fd: dup_hash_map_fd(&self.bpf, "cap_task")?,
            cap_pid_alias_fd: dup_hash_map_fd(&self.bpf, "cap_pid_alias")?,
            cap_pidns_config_fd: dup_array_map_fd(&self.bpf, "cap_pidns_config")?,
            cap_state_fd: dup_hash_map_fd(&self.bpf, "cap_state")?,
            cap_policy_fd: dup_hash_map_fd(&self.bpf, "cap_policy")?,
            cap_stats_fd: dup_array_map_fd(&self.bpf, "cap_stats")?,
            cap_snapshot_status_fd: dup_array_map_fd(&self.bpf, "cap_snapshot_status")?,
            ts_counts_fd: dup_array_map_fd(&self.bpf, "ts_counts")?,
            snapshot_updates_fd: dup_hash_map_fd(&self.bpf, "te_snapshot_updates")?,
            snapshot_rules_fd: dup_hash_map_fd(&self.bpf, "te_snapshot_rules")?,
            staged_snapshots_fd: dup_hash_map_fd(&self.bpf, "te_staged_snapshots")?,
            active_snapshots_fd: dup_hash_map_fd(&self.bpf, "te_active_snapshots")?,
            staged_rule_patches_fd: dup_hash_map_fd(&self.bpf, "te_staged_rule_patches")?,
            active_rule_patches_fd: dup_hash_map_fd(&self.bpf, "te_active_rule_patches")?,
            active_rule_patch_masks_fd: dup_hash_map_fd(&self.bpf, "te_active_rule_patch_masks")?,
            snapshot_stats_fd: dup_array_map_fd(&self.bpf, "te_snapshot_stats")?,
            append_lock: Mutex::new(()),
            append_lock_file: None,
            policy_features: self.policy_features,
        })
    }

    /// Create a map-fd backed domain control handle.
    ///
    /// This handle can be shared with a control plane while the test loader polls
    /// the ring buffer, which is how MCP can bind subagent pids without stopping
    /// enforcement.
    pub fn domain_handle(&self) -> io::Result<DomainHandle> {
        Ok(DomainHandle {
            cap_task_fd: dup_hash_map_fd(&self.bpf, "cap_task")?,
            cap_state_fd: dup_hash_map_fd(&self.bpf, "cap_state")?,
            ts_proc_domains_fd: dup_hash_map_fd(&self.bpf, "ts_proc_domains")?,
            ts_root_fd: dup_hash_map_fd(&self.bpf, "ts_root")?,
        })
    }

    /// Create a child runtime domain and bind a pid using the current loader.
    pub fn bind_child_domain(&self, spec: ChildDomainSpec) -> io::Result<()> {
        self.domain_handle()?.bind_child_domain(spec)
    }

    fn seed_global_proc_state(&mut self, pid: i32, label: u64) -> io::Result<()> {
        if pid <= 0 || label == 0 {
            return Err(err("pid and label must both be set"));
        }

        let mut proc: HashMap<_, i32, ProcState> = HashMap::try_from(
            self.bpf
                .map_mut("ts_proc")
                .ok_or_else(|| err("ts_proc missing"))?,
        )
        .map_err(|e| err(format!("ts_proc: {e}")))?;
        proc.insert(
            pid,
            ProcState {
                labels: label,
                lin_gates: 0,
            },
            0,
        )
        .map_err(|e| err(format!("seed ts_proc: {e}")))?;

        let mut root: HashMap<_, i32, i32> = HashMap::try_from(
            self.bpf
                .map_mut("ts_root")
                .ok_or_else(|| err("ts_root missing"))?,
        )
        .map_err(|e| err(format!("ts_root: {e}")))?;
        root.insert(pid, pid, 0)
            .map_err(|e| err(format!("seed ts_root: {e}")))?;
        Ok(())
    }

    /// Seed `pid` and its future descendants with an initial global label, but
    /// do not create a mutable runtime domain for policy deltas.
    pub fn seed_global_label(&mut self, pid: i32, label: u64) -> io::Result<()> {
        self.seed_global_proc_state(pid, label)?;
        let mut pid_map: HashMap<_, i32, u32> = HashMap::try_from(
            self.bpf
                .map_mut("cap_task")
                .ok_or_else(|| err("cap_task missing"))?,
        )
        .map_err(|e| err(format!("cap_task: {e}")))?;
        pid_map
            .insert(pid, GLOBAL_ACTIVE_DOMAIN_ID, 0)
            .map_err(|e| err(format!("seed cap_task: {e}")))?;
        Ok(())
    }

    /// Seed `pid` and its future descendants with an initial label.
    pub fn seed_label(&mut self, pid: i32, label: u64) -> io::Result<()> {
        self.seed_global_proc_state(pid, label)?;
        self.bind_state(
            pid,
            pid as u32,
            CapState {
                scope_id: 1,
                labels: label,
                authority_mask: AUTH_BIND_RULE
                    | AUTH_NARROW_SCOPE
                    | AUTH_ADD_LABEL
                    | AUTH_REQUIRE_GATE
                    | AUTH_DECLASSIFY
                    | AUTH_DELEGATE
                    | AUTH_REPLACE_SNAPSHOT
                    | AUTH_PATCH_RULE,
                target_mask: TARGET_SELF | TARGET_CHILD,
                gate_mask: u64::MAX,
                label_mask: u64::MAX,
                ..CapState::default()
            },
        )?;
        Ok(())
    }

    /// Bind a Linux pid to an engine state id.
    ///
    /// Binding is also a runtime domain boundary. Reset the pid's dynamic
    /// process labels in the target domain so labels inherited from a previous
    /// domain cannot be reinterpreted by the newly bound domain's local rules.
    /// Static initial labels live in `cap_state.labels`.
    pub fn bind_state(&mut self, pid: i32, target_id: u32, state: CapState) -> io::Result<()> {
        if pid <= 0 || target_id == 0 {
            return Err(err("pid and target id must both be set"));
        }
        {
            let mut states: HashMap<_, u32, CapState> = HashMap::try_from(
                self.bpf
                    .map_mut("cap_state")
                    .ok_or_else(|| err("cap_state missing"))?,
            )
            .map_err(|e| err(format!("cap_state: {e}")))?;
            upsert_cap_state(&mut states, target_id, state)?;
        }
        {
            let mut proc: HashMap<_, PidDomainKey, ProcState> = HashMap::try_from(
                self.bpf
                    .map_mut("ts_proc_domains")
                    .ok_or_else(|| err("ts_proc_domains missing"))?,
            )
            .map_err(|e| err(format!("ts_proc_domains: {e}")))?;
            proc.insert(
                PidDomainKey {
                    pid,
                    domain_id: target_id,
                },
                ProcState {
                    labels: 0,
                    lin_gates: 0,
                },
                0,
            )
            .map_err(|e| err(format!("bind ts_proc_domains: {e}")))?;
        }
        {
            let mut pid_map: HashMap<_, i32, u32> = HashMap::try_from(
                self.bpf
                    .map_mut("cap_task")
                    .ok_or_else(|| err("cap_task missing"))?,
            )
            .map_err(|e| err(format!("cap_task: {e}")))?;
            pid_map
                .insert(pid, target_id, 0)
                .map_err(|e| err(format!("seed cap_task: {e}")))?;
        }
        Ok(())
    }

    /// Submit a runtime policy delta through the user-to-kernel ring buffer.
    ///
    /// The BPF side admits the request only if `caller_pid` maps to a state with
    /// the needed authority masks, and then applies a monotonic delta to
    /// `cap_state`. The caller normally sets `caller_pid` to its own pid; this
    /// method triggers a `getpid` syscall so the BPF drain hook runs.
    pub fn submit_delta(&self, req: DeltaRequest) -> io::Result<()> {
        let map = self
            .bpf
            .map("cap_req")
            .ok_or_else(|| err("cap_req missing"))?;
        let map_data = match map {
            Map::Unsupported(data) => data,
            _ => return Err(err("cap_req is not a user ringbuf map")),
        };
        let fd = map_data.fd().as_fd().as_raw_fd();
        unsafe {
            let rb = libbpf_sys::user_ring_buffer__new(fd, std::ptr::null());
            if rb.is_null() {
                return Err(io::Error::last_os_error());
            }
            let sample = libbpf_sys::user_ring_buffer__reserve(
                rb,
                std::mem::size_of::<DeltaRequest>() as u32,
            );
            if sample.is_null() {
                let e = io::Error::last_os_error();
                libbpf_sys::user_ring_buffer__free(rb);
                return Err(e);
            }
            std::ptr::copy_nonoverlapping(
                &req as *const DeltaRequest as *const u8,
                sample as *mut u8,
                std::mem::size_of::<DeltaRequest>(),
            );
            libbpf_sys::user_ring_buffer__submit(rb, sample);
            libbpf_sys::user_ring_buffer__free(rb);
            libc::syscall(libc::SYS_getpid);
        }
        Ok(())
    }

    pub fn run(&mut self, stop: &AtomicBool, mut on: impl FnMut(Violation)) -> io::Result<()> {
        let mut ring = RingBuf::try_from(self.bpf.map_mut("rb").ok_or_else(|| err("rb missing"))?)
            .map_err(|e| err(format!("rb: {e}")))?;
        let fd = ring.as_raw_fd();

        while !stop.load(Ordering::Relaxed) {
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let r = unsafe { libc::poll(&mut pfd, 1, 100) };
            if r < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            while let Some(item) = ring.next() {
                let bytes: &[u8] = &item;
                if bytes.len() < std::mem::size_of::<Event>() {
                    continue;
                }
                let e: Event = unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const Event) };
                if e.etype != EVENT_TYPE_TAINT_VIOLATION {
                    continue;
                }
                on(decode(&e));
            }
        }
        Ok(())
    }
}

impl CompatibilityLoader {
    pub fn load(
        config_blob: &[u8],
        control_pid: i32,
        target_pid: i32,
        label: u64,
    ) -> io::Result<Self> {
        let mut loader = Loader::load_legacy(config_blob)?;
        loader.protect_pid(control_pid)?;
        loader.seed_global_label(target_pid, label)?;
        Ok(Self(loader))
    }

    pub fn run(&mut self, stop: &AtomicBool, on: impl FnMut(Violation)) -> io::Result<()> {
        self.0.run(stop, on)
    }
}

// ── Map population helpers ──────────────────────────────────────────

fn populate_update_map(bpf: &mut Ebpf, cfg: &CConfig) -> io::Result<()> {
    let mut updates_map: Array<_, CUpdate> = Array::try_from(
        bpf.map_mut("ts_updates")
            .ok_or_else(|| err("map ts_updates missing"))?,
    )
    .map_err(|e| err(format!("ts_updates: {e}")))?;
    for i in 0..cfg.n_updates as usize {
        updates_map
            .set(i as u32, cfg.updates[i], 0)
            .map_err(|e| err(format!("ts_updates[{i}]: {e}")))?;
    }
    Ok(())
}

fn populate_rule_map(bpf: &mut Ebpf, cfg: &CConfig) -> io::Result<()> {
    let mut rules_map: Array<_, CRule> = Array::try_from(
        bpf.map_mut("ts_rules")
            .ok_or_else(|| err("map ts_rules missing"))?,
    )
    .map_err(|e| err(format!("ts_rules: {e}")))?;
    for i in 0..cfg.n_rules as usize {
        rules_map
            .set(i as u32, cfg.rules[i], 0)
            .map_err(|e| err(format!("ts_rules[{i}]: {e}")))?;
    }
    Ok(())
}

fn policy_mask_set(mask: &mut CapPolicyMask, idx: usize) {
    if idx < 64 {
        mask.lo |= 1u64 << idx;
    } else {
        mask.hi |= 1u64 << (idx - 64);
    }
}

fn populate_policy_mask_map(bpf: &mut Ebpf, cfg: &CConfig) -> io::Result<()> {
    let mut masks: Vec<(u32, CapPolicyMask)> = Vec::new();
    for i in 0..cfg.n_rules as usize {
        let domain_id = cfg.rules[i].domain_id;
        if let Some((_, mask)) = masks.iter_mut().find(|(id, _)| *id == domain_id) {
            policy_mask_set(mask, i);
        } else {
            let mut mask = CapPolicyMask::default();
            policy_mask_set(&mut mask, i);
            masks.push((domain_id, mask));
        }
    }

    let mut policy_map: HashMap<_, u32, CapPolicyMask> = HashMap::try_from(
        bpf.map_mut("cap_policy")
            .ok_or_else(|| err("map cap_policy missing"))?,
    )
    .map_err(|e| err(format!("cap_policy: {e}")))?;
    for (domain_id, mask) in masks {
        policy_map
            .insert(domain_id, mask, 0)
            .map_err(|e| err(format!("cap_policy[{domain_id}]: {e}")))?;
    }
    Ok(())
}

// ── Runtime policy deltas via cap_req ring buffer ──────────────────

const CAP_REQ_APPEND_UPDATE: i32 = -4;
const CAP_REQ_APPEND_RULE: i32 = -5;
const CAP_REQ_COMMIT_SNAPSHOT: i32 = -6;
const CAP_REQ_PATCH_RULE: i32 = -7;

#[repr(C)]
#[derive(Clone, Copy)]
struct CommitSnapshot {
    tag: i32,
    caller_pid: i32,
    target_id: u32,
    _pad: u32,
    snapshot_id: u64,
    expected_snapshot_id: u64,
    expected_epoch: u64,
    expected_append_rule_head: u32,
    expected_append_update_head: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AppendUpdate {
    tag: i32,
    caller_pid: i32,
    target_id: u32,
    new_scope_id: u32,
    required_mask: u64,
    entry: CUpdate,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AppendRule {
    tag: i32,
    caller_pid: i32,
    target_id: u32,
    new_scope_id: u32,
    required_mask: u64,
    entry: CRule,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PatchRule {
    tag: i32,
    caller_pid: i32,
    target_id: u32,
    _pad: u32,
    patch_id: u64,
    expected_snapshot_id: u64,
    expected_revision: u64,
    expected_rule_digest: u64,
}

/// A handle for appending runtime policy deltas into a running eBPF engine.
///
/// Holds only the `cap_req` user ring buffer fd (via a dup'd `OwnedFd`).
/// `Send + Sync` — safe to share across threads and the async MCP server.
pub struct ReloadHandle {
    cap_req_fd: std::os::fd::OwnedFd,
    cap_task_fd: std::os::fd::OwnedFd,
    cap_pid_alias_fd: std::os::fd::OwnedFd,
    cap_pidns_config_fd: std::os::fd::OwnedFd,
    cap_state_fd: std::os::fd::OwnedFd,
    cap_policy_fd: std::os::fd::OwnedFd,
    cap_stats_fd: std::os::fd::OwnedFd,
    cap_snapshot_status_fd: std::os::fd::OwnedFd,
    ts_counts_fd: std::os::fd::OwnedFd,
    snapshot_updates_fd: std::os::fd::OwnedFd,
    snapshot_rules_fd: std::os::fd::OwnedFd,
    staged_snapshots_fd: std::os::fd::OwnedFd,
    active_snapshots_fd: std::os::fd::OwnedFd,
    staged_rule_patches_fd: std::os::fd::OwnedFd,
    active_rule_patches_fd: std::os::fd::OwnedFd,
    active_rule_patch_masks_fd: std::os::fd::OwnedFd,
    snapshot_stats_fd: std::os::fd::OwnedFd,
    append_lock: Mutex<()>,
    append_lock_file: Option<std::fs::File>,
    policy_features: u32,
}

unsafe impl Send for ReloadHandle {}
unsafe impl Sync for ReloadHandle {}

struct FileLockGuard(RawFd);

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.0, libc::LOCK_UN);
        }
    }
}

impl ReloadHandle {
    fn lock_append_file(&self) -> io::Result<Option<FileLockGuard>> {
        let Some(file) = &self.append_lock_file else {
            return Ok(None);
        };
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Some(FileLockGuard(file.as_raw_fd())))
    }

    fn submit_raw(&self, data: &[u8]) -> io::Result<()> {
        let fd = self.cap_req_fd.as_raw_fd();
        unsafe {
            let rb = libbpf_sys::user_ring_buffer__new(fd, std::ptr::null());
            if rb.is_null() {
                return Err(io::Error::last_os_error());
            }
            let sample = libbpf_sys::user_ring_buffer__reserve(rb, data.len() as u32);
            if sample.is_null() {
                let e = io::Error::last_os_error();
                libbpf_sys::user_ring_buffer__free(rb);
                return Err(e);
            }
            std::ptr::copy_nonoverlapping(data.as_ptr(), sample as *mut u8, data.len());
            libbpf_sys::user_ring_buffer__submit(rb, sample);
            libbpf_sys::user_ring_buffer__free(rb);
            libc::syscall(libc::SYS_getpid);
        }
        Ok(())
    }

    fn submit<T: Copy>(&self, val: &T) -> io::Result<()> {
        let bytes = unsafe {
            std::slice::from_raw_parts(val as *const T as *const u8, std::mem::size_of::<T>())
        };
        self.submit_raw(bytes)
    }

    fn count_slot(&self, slot: u32) -> io::Result<u32> {
        let mut value = 0u32;
        let rc = unsafe {
            libbpf_sys::bpf_map_lookup_elem(
                self.ts_counts_fd.as_raw_fd(),
                &slot as *const u32 as *const std::ffi::c_void,
                &mut value as *mut u32 as *mut std::ffi::c_void,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(value)
    }

    fn capability_stat(&self, slot: u32) -> io::Result<u64> {
        let mut value = 0u64;
        let rc = unsafe {
            libbpf_sys::bpf_map_lookup_elem(
                self.cap_stats_fd.as_raw_fd(),
                &slot as *const u32 as *const std::ffi::c_void,
                &mut value as *mut u64 as *mut std::ffi::c_void,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(value)
    }

    fn snapshot_admission_status(&self) -> io::Result<u32> {
        let key = 0u32;
        let mut value = 0u32;
        let rc = unsafe {
            libbpf_sys::bpf_map_lookup_elem(
                self.cap_snapshot_status_fd.as_raw_fd(),
                &key as *const u32 as *const std::ffi::c_void,
                &mut value as *mut u32 as *mut std::ffi::c_void,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(value)
    }

    fn current_kernel_pid(&self) -> io::Result<i32> {
        unsafe {
            libc::syscall(libc::SYS_getpid);
        }
        let pid = self.snapshot_admission_status()?;
        if pid == 0 || pid > i32::MAX as u32 {
            return Err(err("kernel did not publish a valid current pid"));
        }
        Ok(pid as i32)
    }

    fn configure_current_pid_namespace(&self) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;

        let metadata = std::fs::metadata("/proc/self/ns/pid")?;
        let cfg = CapPidnsConfig {
            dev: metadata.dev(),
            ino: metadata.ino(),
        };
        let key = 0u32;
        let rc = unsafe {
            libbpf_sys::bpf_map_update_elem(
                self.cap_pidns_config_fd.as_raw_fd(),
                &key as *const u32 as *const std::ffi::c_void,
                &cfg as *const CapPidnsConfig as *const std::ffi::c_void,
                BPF_ANY,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Publish and resolve the current process from its PID-namespace id to
    /// the initial-namespace pid used by BPF task hooks.
    pub fn register_current_pid_alias(&self, namespace_pid: i32) -> io::Result<i32> {
        if namespace_pid <= 0 || namespace_pid != unsafe { libc::getpid() } {
            return Err(err("namespace pid must identify the current process"));
        }
        self.configure_current_pid_namespace()?;
        let mut aliases: HashMap<_, i32, i32> = hash_map_from_fd(&self.cap_pid_alias_fd)?;
        if map_get_optional(&aliases, &namespace_pid, "lookup stale current pid alias")?.is_some() {
            aliases
                .remove(&namespace_pid)
                .map_err(|e| err(format!("remove stale current pid alias: {e}")))?;
        }
        if unsafe { libc::kill(namespace_pid, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        for _ in 0..20 {
            if let Some(pid) = self.pid_alias(namespace_pid)? {
                return Ok(pid);
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        Err(err(format!(
            "kernel did not publish a pid alias for namespace pid {namespace_pid}"
        )))
    }

    /// Resolve a PID-namespace id recorded by the kernel handshake.
    pub fn pid_alias(&self, namespace_pid: i32) -> io::Result<Option<i32>> {
        if namespace_pid <= 0 {
            return Err(err("namespace pid must be positive"));
        }
        let aliases: HashMap<_, i32, i32> = hash_map_from_fd(&self.cap_pid_alias_fd)?;
        map_get_optional(&aliases, &namespace_pid, "lookup pid alias")
    }

    /// Resolve an already-running process to the initial-namespace tgid used
    /// by BPF hooks. A pidfd fixes the process identity before a signal-zero
    /// LSM handshake publishes the target task's kernel-visible tgid.
    pub fn resolve_external_kernel_pid(
        &self,
        caller_kernel_pid: i32,
        namespace_pid: i32,
    ) -> io::Result<i32> {
        if caller_kernel_pid <= 0 || namespace_pid <= 1 {
            return Err(err(
                "caller kernel pid and external namespace pid must both be valid",
            ));
        }
        let request_key = caller_kernel_pid
            .checked_neg()
            .ok_or_else(|| err("caller kernel pid cannot form an alias request key"))?;
        let pidfd_raw = unsafe { libc::syscall(libc::SYS_pidfd_open, namespace_pid, 0u32) };
        if pidfd_raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd_raw as RawFd) };
        let mut aliases: HashMap<_, i32, i32> = hash_map_from_fd(&self.cap_pid_alias_fd)?;
        if let Some(_existing_kernel_pid) =
            map_get_optional(&aliases, &namespace_pid, "lookup stale external pid alias")?
        {
            aliases
                .remove(&namespace_pid)
                .map_err(|e| err(format!("remove stale external pid alias: {e}")))?;
        }
        if map_get_optional(
            &aliases,
            &request_key,
            "lookup stale external pid alias request",
        )?
        .is_some()
        {
            aliases
                .remove(&request_key)
                .map_err(|e| err(format!("remove stale external pid alias request: {e}")))?;
        }
        aliases
            .insert(request_key, namespace_pid, BPF_NOEXIST)
            .map_err(|e| err(format!("stage external pid alias request: {e}")))?;

        let result = (|| {
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    pidfd.as_raw_fd(),
                    0,
                    std::ptr::null::<libc::siginfo_t>(),
                    0u32,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            for _ in 0..20 {
                if let Some(kernel_pid) =
                    map_get_optional(&aliases, &namespace_pid, "lookup external pid alias")?
                {
                    if kernel_pid > 0 {
                        return Ok(kernel_pid);
                    }
                    return Err(err("kernel published an invalid external pid alias"));
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Err(err(format!(
                "kernel did not publish an external pid alias for namespace pid {namespace_pid}"
            )))
        })();
        let request_cleanup = match map_get_optional(
            &aliases,
            &request_key,
            "lookup external pid alias request for cleanup",
        ) {
            Ok(Some(_)) => aliases
                .remove(&request_key)
                .map_err(|e| err(format!("remove external pid alias request: {e}"))),
            Ok(None) => Ok(()),
            Err(error) => Err(error),
        };
        let alias_cleanup = match map_get_optional(
            &aliases,
            &namespace_pid,
            "lookup external pid alias for cleanup",
        ) {
            Ok(Some(_)) => aliases
                .remove(&namespace_pid)
                .map_err(|e| err(format!("remove external pid alias: {e}"))),
            Ok(None) => Ok(()),
            Err(error) => Err(error),
        };
        match (result, request_cleanup, alias_cleanup) {
            (Ok(kernel_pid), Ok(()), Ok(())) => Ok(kernel_pid),
            (Err(error), _, _) => Err(error),
            (Ok(_), Err(error), _) | (Ok(_), Ok(()), Err(error)) => Err(error),
        }
    }

    fn snapshot_stat(&self, slot: u32) -> io::Result<u64> {
        let mut value = 0u64;
        let rc = unsafe {
            libbpf_sys::bpf_map_lookup_elem(
                self.snapshot_stats_fd.as_raw_fd(),
                &slot as *const u32 as *const std::ffi::c_void,
                &mut value as *mut u64 as *mut std::ffi::c_void,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(value)
    }

    fn set_count_slot(&self, slot: u32, value: u32) -> io::Result<()> {
        let rc = unsafe {
            libbpf_sys::bpf_map_update_elem(
                self.ts_counts_fd.as_raw_fd(),
                &slot as *const u32 as *const std::ffi::c_void,
                &value as *const u32 as *const std::ffi::c_void,
                BPF_ANY,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn cap_policy_mask(&self, domain_id: u32) -> io::Result<Option<CapPolicyMask>> {
        let mut value = CapPolicyMask::default();
        let rc = unsafe {
            libbpf_sys::bpf_map_lookup_elem(
                self.cap_policy_fd.as_raw_fd(),
                &domain_id as *const u32 as *const std::ffi::c_void,
                &mut value as *mut CapPolicyMask as *mut std::ffi::c_void,
            )
        };
        if rc == 0 {
            return Ok(Some(value));
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        Err(e)
    }

    fn restore_cap_policy_mask(
        &self,
        domain_id: u32,
        before: Option<CapPolicyMask>,
    ) -> io::Result<()> {
        let rc = unsafe {
            match before {
                Some(mask) => libbpf_sys::bpf_map_update_elem(
                    self.cap_policy_fd.as_raw_fd(),
                    &domain_id as *const u32 as *const std::ffi::c_void,
                    &mask as *const CapPolicyMask as *const std::ffi::c_void,
                    BPF_ANY,
                ),
                None => libbpf_sys::bpf_map_delete_elem(
                    self.cap_policy_fd.as_raw_fd(),
                    &domain_id as *const u32 as *const std::ffi::c_void,
                ),
            }
        };
        if rc != 0 {
            let e = io::Error::last_os_error();
            if before.is_none() && e.raw_os_error() == Some(libc::ENOENT) {
                return Ok(());
            }
            return Err(e);
        }
        Ok(())
    }

    fn restore_append_state(
        &self,
        target_id: u32,
        rules_before: u32,
        updates_before: u32,
        policy_before: Option<CapPolicyMask>,
    ) -> io::Result<()> {
        let mut first_err = None;
        if let Err(e) = self.set_count_slot(0, rules_before) {
            first_err.get_or_insert(e);
        }
        if let Err(e) = self.set_count_slot(1, updates_before) {
            first_err.get_or_insert(e);
        }
        if let Err(e) = self.restore_cap_policy_mask(target_id, policy_before) {
            first_err.get_or_insert(e);
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(())
    }

    pub fn clear_runtime_state(&self) -> io::Result<()> {
        let _guard = self
            .append_lock
            .lock()
            .map_err(|e| err(format!("append lock poisoned: {e}")))?;
        let _file_guard = self.lock_append_file()?;
        self.set_count_slot(0, 0)?;
        self.set_count_slot(1, 0)?;
        clear_hash_map::<i32, u32>(&self.cap_task_fd, "cap_task")?;
        clear_hash_map::<i32, i32>(&self.cap_pid_alias_fd, "cap_pid_alias")?;
        clear_hash_map::<u32, CapState>(&self.cap_state_fd, "cap_state")?;
        clear_hash_map::<u32, CapPolicyMask>(&self.cap_policy_fd, "cap_policy")?;
        clear_hash_map::<SnapshotEntryKey, CUpdate>(
            &self.snapshot_updates_fd,
            "te_snapshot_updates",
        )?;
        clear_hash_map::<SnapshotEntryKey, CRule>(&self.snapshot_rules_fd, "te_snapshot_rules")?;
        clear_hash_map::<SnapshotKey, SnapshotDescriptor>(
            &self.staged_snapshots_fd,
            "te_staged_snapshots",
        )?;
        clear_hash_map::<u32, SnapshotDescriptor>(
            &self.active_snapshots_fd,
            "te_active_snapshots",
        )?;
        clear_hash_map::<StagedRulePatchKey, RulePatchBundle>(
            &self.staged_rule_patches_fd,
            "te_staged_rule_patches",
        )?;
        clear_hash_map::<RulePatchKey, RulePatchBundle>(
            &self.active_rule_patches_fd,
            "te_active_rule_patches",
        )?;
        clear_hash_map::<SnapshotKey, RulePatchMask>(
            &self.active_rule_patch_masks_fd,
            "te_active_rule_patch_masks",
        )
    }

    fn submit_expect_count<T: Copy>(
        &self,
        val: &T,
        count_slot: u32,
        before: u32,
        what: &str,
    ) -> io::Result<()> {
        self.submit(val)?;
        for _ in 0..10 {
            let after = self.count_slot(count_slot)?;
            if after == before + 1 {
                return Ok(());
            }
            if after != before {
                return Err(err(format!(
                    "{what} changed count from {before} to {after}, expected {}",
                    before + 1
                )));
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        Err(err(format!(
            "{what} was not admitted by the kernel; count remained {before}"
        )))
    }

    pub fn domain_for_pid(&self, pid: i32) -> io::Result<Option<u32>> {
        let tasks: HashMap<_, i32, u32> = hash_map_from_fd(&self.cap_task_fd)?;
        map_get_optional(&tasks, &pid, "lookup pid domain")
    }

    /// Return the immutable snapshot currently selected for a runtime domain.
    pub fn query_policy_activation(
        &self,
        target_id: u32,
    ) -> io::Result<Option<SnapshotDescriptor>> {
        let active: HashMap<_, u32, SnapshotDescriptor> =
            hash_map_from_fd(&self.active_snapshots_fd)?;
        map_get_optional(&active, &target_id, "lookup active policy snapshot")
    }

    /// Capture the complete compare-and-swap state required by stage/commit.
    pub fn snapshot_expectation(&self, target_id: u32) -> io::Result<SnapshotExpectation> {
        let active = self.query_policy_activation(target_id)?.unwrap_or_default();
        Ok(SnapshotExpectation {
            snapshot_id: active.snapshot_id,
            epoch: active.epoch,
            append_rule_head: self.count_slot(0)?,
            append_update_head: self.count_slot(1)?,
        })
    }

    /// Read the effective state of one logical source rule. Revision zero means
    /// the immutable base snapshot is active; later revisions are rule patches.
    pub fn query_rule_patch(
        &self,
        target_id: u32,
        snapshot_id: u64,
        source_rule_id: u32,
        source_rule_slot: u16,
    ) -> io::Result<RulePatchStatus> {
        let active = self
            .query_policy_activation(target_id)?
            .ok_or_else(|| err(format!("domain {target_id} has no active snapshot")))?;
        if active.snapshot_id != snapshot_id {
            return Err(err(format!(
                "stale snapshot base: requested {snapshot_id}, active snapshot is {}",
                active.snapshot_id
            )));
        }
        if source_rule_id == 0 || source_rule_slot as usize >= MAX_RULES {
            return Err(err("source rule identity is invalid"));
        }

        let base_key = SnapshotEntryKey {
            snapshot_id,
            domain_id: target_id,
            index: u32::from(source_rule_slot),
        };
        let base_rules: HashMap<_, SnapshotEntryKey, CRule> =
            hash_map_from_fd(&self.snapshot_rules_fd)?;
        let base = map_get(&base_rules, &base_key, "lookup source rule base")?;
        if base.source_rule_id != source_rule_id
            || base.source_rule_slot != source_rule_slot
            || base.source_rule_ordinal != 0
        {
            return Err(err(
                "source rule identity does not select an active snapshot rule",
            ));
        }

        let mask_key = SnapshotKey {
            snapshot_id,
            domain_id: target_id,
            _pad: 0,
        };
        let masks: HashMap<_, SnapshotKey, RulePatchMask> =
            hash_map_from_fd(&self.active_rule_patch_masks_fd)?;
        let mask = map_get_optional(&masks, &mask_key, "lookup active rule patch mask")?
            .unwrap_or_default();
        let patched = if source_rule_slot < 64 {
            mask.lo & (1u64 << source_rule_slot) != 0
        } else {
            mask.hi & (1u64 << (source_rule_slot - 64)) != 0
        };
        if patched {
            let patch_key = RulePatchKey {
                snapshot_id,
                domain_id: target_id,
                source_rule_slot,
                _pad: 0,
            };
            let patches: HashMap<_, RulePatchKey, RulePatchBundle> =
                hash_map_from_fd(&self.active_rule_patches_fd)?;
            let bundle = map_get(&patches, &patch_key, "lookup active rule patch")?;
            if bundle.source_rule_id != source_rule_id || bundle.snapshot_id != snapshot_id {
                return Err(err("active rule patch identity is inconsistent"));
            }
            return Ok(RulePatchStatus {
                snapshot_id,
                source_rule_id,
                source_rule_slot,
                revision: bundle.revision,
                rule_digest: bundle.rule_digest,
                state: bundle.state,
                rule_count: bundle.rule_count,
            });
        }

        let mut rule_count = 0u16;
        // Lowerings for one logical source rule are contiguous and the slot is
        // its first entry. Stop at the first different identity so a query is
        // O(lowerings), not O(all snapshot rules).
        for index in u32::from(source_rule_slot)..active.rule_count {
            let key = SnapshotEntryKey {
                snapshot_id,
                domain_id: target_id,
                index,
            };
            if let Some(rule) = map_get_optional(&base_rules, &key, "count source rule entries")? {
                if rule.source_rule_id == source_rule_id
                    && rule.source_rule_slot == source_rule_slot
                {
                    rule_count = rule_count.saturating_add(1);
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        Ok(RulePatchStatus {
            snapshot_id,
            source_rule_id,
            source_rule_slot,
            revision: 0,
            rule_digest: base.source_rule_digest,
            state: RULE_PATCH_ACTIVE,
            rule_count,
        })
    }

    /// Stage and atomically activate one complete logical-rule bundle.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_rule_patch(
        &self,
        caller_pid: i32,
        target_id: u32,
        patch_id: u64,
        expected_snapshot_id: u64,
        expected_revision: u64,
        expected_rule_digest: u64,
        source_rule_id: u32,
        source_rule_slot: u16,
        state: u8,
        new_rule_digest: u64,
        rule_bytes: &[u8],
    ) -> io::Result<RulePatchApplyResult> {
        if caller_pid <= 0 || target_id == 0 || patch_id == 0 || expected_snapshot_id == 0 {
            return Err(err(
                "caller_pid, target_id, patch_id, and expected_snapshot_id must be set",
            ));
        }
        let rule_size = std::mem::size_of::<CRule>();
        if rule_bytes.len() % rule_size != 0 {
            return Err(err("rule patch byte length is not a whole CRule array"));
        }
        let rule_count = rule_bytes.len() / rule_size;
        if state == RULE_PATCH_ACTIVE {
            if rule_count == 0 || rule_count > MAX_RULE_PATCH_CLAUSES {
                return Err(err(format!(
                    "REQUIRES_SNAPSHOT_REPLACE: rule patch lowers to {rule_count} entries; supported range is 1..={MAX_RULE_PATCH_CLAUSES}"
                )));
            }
        } else if state == RULE_PATCH_DELETED {
            if rule_count != 0 {
                return Err(err("deleted rule patch must not contain rule entries"));
            }
        } else {
            return Err(err("unknown rule patch state"));
        }

        let _guard = self
            .append_lock
            .lock()
            .map_err(|e| err(format!("rule patch lock poisoned: {e}")))?;
        let _file_guard = self.lock_append_file()?;
        let current = self.query_rule_patch(
            target_id,
            expected_snapshot_id,
            source_rule_id,
            source_rule_slot,
        )?;
        if current.revision != expected_revision || current.rule_digest != expected_rule_digest {
            return Err(err(format!(
                "stale rule patch base: expected revision {expected_revision} digest {expected_rule_digest:#x}, active state is {current:?}"
            )));
        }
        self.precheck_append_authority(caller_pid, target_id, AUTH_PATCH_RULE, 0, 0, 0)?;

        let mut bundle: RulePatchBundle = unsafe { std::mem::zeroed() };
        bundle.snapshot_id = expected_snapshot_id;
        bundle.revision = expected_revision
            .checked_add(1)
            .ok_or_else(|| err("rule patch revision exhausted"))?;
        bundle.rule_digest = new_rule_digest;
        bundle.source_rule_id = source_rule_id;
        bundle.source_rule_slot = source_rule_slot;
        bundle.rule_count = rule_count as u16;
        bundle.state = state;
        for index in 0..rule_count {
            let offset = index * rule_size;
            let mut rule =
                unsafe { std::ptr::read_unaligned(rule_bytes[offset..].as_ptr().cast::<CRule>()) };
            rule.domain_id = target_id;
            if rule.source_rule_id != source_rule_id
                || rule.source_rule_slot != source_rule_slot
                || usize::from(rule.source_rule_ordinal) != index
                || rule.source_rule_digest != new_rule_digest
            {
                return Err(err(format!(
                    "rule patch entry[{index}] has inconsistent logical rule identity"
                )));
            }
            materialize_v1_file_rule(&mut rule, &format!("rule patch entry[{index}]"))?;
            bundle.rules[index] = rule;
        }
        if state == RULE_PATCH_ACTIVE {
            let mut cfg = boxed_config_zeroed();
            cfg.n_rules = rule_count as u32;
            cfg.rules[..rule_count].copy_from_slice(&bundle.rules[..rule_count]);
            validate_supported_features(&cfg, self.policy_features, "runtime rule patch")
                .map_err(|error| {
                    err(format!(
                        "REQUIRES_SNAPSHOT_REPLACE: the active engine hook profile cannot enforce this rule patch: {error}"
                    ))
                })?;
        }

        let stage_started = std::time::Instant::now();
        let staged_key = StagedRulePatchKey {
            patch_id,
            domain_id: target_id,
            _pad: 0,
        };
        let mut staged: HashMap<_, StagedRulePatchKey, RulePatchBundle> =
            hash_map_from_fd(&self.staged_rule_patches_fd)?;
        staged
            .insert(staged_key, bundle, BPF_NOEXIST)
            .map_err(|e| err(format!("stage rule patch {patch_id}: {e}")))?;
        let stage_elapsed = stage_started.elapsed();
        let activate_started = std::time::Instant::now();
        let submit = self.submit(&PatchRule {
            tag: CAP_REQ_PATCH_RULE,
            caller_pid,
            target_id,
            _pad: 0,
            patch_id,
            expected_snapshot_id,
            expected_revision,
            expected_rule_digest,
        });
        if let Err(error) = submit {
            let _ = staged.remove(&staged_key);
            return Err(error);
        }

        let activate_elapsed = activate_started.elapsed();
        let readback_started = std::time::Instant::now();

        let mut observed = None;
        for _ in 0..20 {
            if let Ok(status) = self.query_rule_patch(
                target_id,
                expected_snapshot_id,
                source_rule_id,
                source_rule_slot,
            ) {
                if status.revision == bundle.revision
                    && status.rule_digest == new_rule_digest
                    && status.state == state
                {
                    observed = Some(status);
                    break;
                }
                if status != current {
                    let _ = staged.remove(&staged_key);
                    return Err(err(format!(
                        "rule patch selected unexpected active state {status:?}"
                    )));
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let cleanup = staged
            .remove(&staged_key)
            .map_err(|e| err(format!("remove staged rule patch {patch_id}: {e}")));
        if let Some(status) = observed {
            cleanup?;
            return Ok(RulePatchApplyResult {
                status,
                stage: stage_elapsed,
                activate: activate_elapsed,
                readback: readback_started.elapsed(),
            });
        }
        let _ = cleanup;
        Err(err(format!(
            "kernel did not activate rule patch {patch_id}; accepted={} rejected={}",
            self.capability_stat(0).unwrap_or_default(),
            self.capability_stat(1).unwrap_or_default()
        )))
    }

    /// Stage a complete, immutable policy snapshot without changing enforcement.
    ///
    /// The caller must hold snapshot-replacement authority over `target_id`.  All
    /// entries are inserted with `BPF_NOEXIST`; a snapshot id can therefore never
    /// be rewritten or silently reused during an engine lifetime.
    pub fn stage_policy_snapshot(
        &self,
        caller_pid: i32,
        target_id: u32,
        snapshot_id: u64,
        expected: SnapshotExpectation,
        policy_blob: &[u8],
    ) -> io::Result<SnapshotDescriptor> {
        if caller_pid <= 0 || target_id == 0 || snapshot_id == 0 {
            return Err(err(
                "caller_pid, target_id, and snapshot_id must all be set",
            ));
        }
        let cfg = config_from_blob(policy_blob, "policy snapshot")?;
        validate_supported_features(&cfg, self.policy_features, "policy snapshot")?;
        if cfg.n_rules as usize > MAX_RULES || cfg.n_updates as usize > MAX_UPDATES {
            return Err(err(
                "policy snapshot exceeds the fixed kernel table capacity",
            ));
        }

        let _guard = self
            .append_lock
            .lock()
            .map_err(|e| err(format!("snapshot lock poisoned: {e}")))?;
        let _file_guard = self.lock_append_file()?;
        let actual = self.snapshot_expectation(target_id)?;
        if actual != expected {
            return Err(err(format!(
                "stale snapshot base: expected {expected:?}, active state is {actual:?}"
            )));
        }
        self.precheck_append_authority(caller_pid, target_id, AUTH_REPLACE_SNAPSHOT, 0, 0, 0)?;

        let snapshot_key = SnapshotKey {
            snapshot_id,
            domain_id: target_id,
            _pad: 0,
        };
        let mut staged: HashMap<_, SnapshotKey, SnapshotDescriptor> =
            hash_map_from_fd(&self.staged_snapshots_fd)?;
        if map_get_optional(&staged, &snapshot_key, "lookup staged policy snapshot")?.is_some() {
            return Err(err(format!(
                "policy snapshot {snapshot_id} is already staged for domain {target_id}"
            )));
        }
        if self
            .query_policy_activation(target_id)?
            .is_some_and(|active| active.snapshot_id == snapshot_id)
        {
            return Err(err(format!(
                "policy snapshot {snapshot_id} is already active for domain {target_id}"
            )));
        }

        let mut updates: HashMap<_, SnapshotEntryKey, CUpdate> =
            hash_map_from_fd(&self.snapshot_updates_fd)?;
        let mut rules: HashMap<_, SnapshotEntryKey, CRule> =
            hash_map_from_fd(&self.snapshot_rules_fd)?;
        let mut inserted_updates = Vec::new();
        let mut inserted_rules = Vec::new();
        let staged_entries = (|| -> io::Result<()> {
            for index in 0..cfg.n_updates {
                let key = SnapshotEntryKey {
                    snapshot_id,
                    domain_id: target_id,
                    index,
                };
                let mut entry = cfg.updates[index as usize];
                entry.domain_id = target_id;
                updates
                    .insert(key, entry, BPF_NOEXIST)
                    .map_err(|e| err(format!("stage snapshot update[{index}]: {e}")))?;
                inserted_updates.push(key);
            }
            for index in 0..cfg.n_rules {
                let key = SnapshotEntryKey {
                    snapshot_id,
                    domain_id: target_id,
                    index,
                };
                let mut entry = cfg.rules[index as usize];
                entry.domain_id = target_id;
                materialize_v1_file_rule(&mut entry, &format!("snapshot rule[{index}]"))?;
                rules
                    .insert(key, entry, BPF_NOEXIST)
                    .map_err(|e| err(format!("stage snapshot rule[{index}]: {e}")))?;
                inserted_rules.push(key);
            }
            Ok(())
        })();
        if let Err(stage_error) = staged_entries {
            for key in inserted_rules.iter().rev() {
                let _ = rules.remove(key);
            }
            for key in inserted_updates.iter().rev() {
                let _ = updates.remove(key);
            }
            return Err(stage_error);
        }

        let descriptor = SnapshotDescriptor {
            snapshot_id,
            epoch: expected.epoch,
            policy_digest: policy_digest64(policy_blob),
            rule_count: cfg.n_rules,
            update_count: cfg.n_updates,
            append_rule_head: expected.append_rule_head,
            append_update_head: expected.append_update_head,
            sealed: 1,
            _pad: 0,
        };
        if let Err(e) = staged.insert(snapshot_key, descriptor, BPF_NOEXIST) {
            for key in inserted_rules.iter().rev() {
                let _ = rules.remove(key);
            }
            for key in inserted_updates.iter().rev() {
                let _ = updates.remove(key);
            }
            return Err(err(format!("seal policy snapshot: {e}")));
        }
        Ok(descriptor)
    }

    /// Atomically activate a previously sealed snapshot after a kernel-side CAS.
    pub fn commit_policy_snapshot(
        &self,
        caller_pid: i32,
        target_id: u32,
        snapshot_id: u64,
        expected: SnapshotExpectation,
    ) -> io::Result<SnapshotDescriptor> {
        let _guard = self
            .append_lock
            .lock()
            .map_err(|e| err(format!("snapshot lock poisoned: {e}")))?;
        let _file_guard = self.lock_append_file()?;
        let actual = self.snapshot_expectation(target_id)?;
        if actual != expected {
            return Err(err(format!(
                "snapshot commit CAS failed: expected {expected:?}, active state is {actual:?}"
            )));
        }
        self.submit(&CommitSnapshot {
            tag: CAP_REQ_COMMIT_SNAPSHOT,
            caller_pid,
            target_id,
            _pad: 0,
            snapshot_id,
            expected_snapshot_id: expected.snapshot_id,
            expected_epoch: expected.epoch,
            expected_append_rule_head: expected.append_rule_head,
            expected_append_update_head: expected.append_update_head,
        })?;
        for _ in 0..20 {
            if let Some(active) = self.query_policy_activation(target_id)? {
                if active.snapshot_id == snapshot_id && active.epoch == expected.epoch + 1 {
                    return Ok(active);
                }
                if active.snapshot_id != expected.snapshot_id || active.epoch != expected.epoch {
                    return Err(err(format!(
                        "snapshot commit selected unexpected active descriptor {active:?}"
                    )));
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let accepted = self.capability_stat(0).unwrap_or_default();
        let rejected = self.capability_stat(1).unwrap_or_default();
        let drained = self.capability_stat(2).unwrap_or_default();
        let dropped = self.capability_stat(3).unwrap_or_default();
        let snapshot_status = self.snapshot_admission_status().unwrap_or_default();
        Err(err(format!(
            "policy snapshot was not admitted by the kernel (snapshot_status={snapshot_status}, accept={accepted}, reject={rejected}, drain={drained}, drop={dropped})"
        )))
    }

    /// Abandon a staged snapshot that has never become active.  Immutable rule
    /// entries remain reserved so the snapshot id cannot be reused.
    pub fn abort_staged_snapshot(&self, target_id: u32, snapshot_id: u64) -> io::Result<()> {
        let _guard = self
            .append_lock
            .lock()
            .map_err(|e| err(format!("snapshot lock poisoned: {e}")))?;
        let _file_guard = self.lock_append_file()?;
        if self
            .query_policy_activation(target_id)?
            .is_some_and(|active| active.snapshot_id == snapshot_id)
        {
            return Err(err("an active policy snapshot cannot be aborted"));
        }
        let mut staged: HashMap<_, SnapshotKey, SnapshotDescriptor> =
            hash_map_from_fd(&self.staged_snapshots_fd)?;
        ignore_missing_remove(
            staged.remove(&SnapshotKey {
                snapshot_id,
                domain_id: target_id,
                _pad: 0,
            }),
            "abort staged policy snapshot",
        )
    }

    fn append_target_mask(caller_domain: u32, target_id: u32, target_state: &CapState) -> u64 {
        let mut mask = 0;
        if caller_domain == target_id {
            mask |= TARGET_SELF;
        }
        if target_state.parent == caller_domain {
            mask |= TARGET_CHILD;
        }
        mask
    }

    fn precheck_append_authority(
        &self,
        caller_pid: i32,
        target_id: u32,
        required_mask: u64,
        add_label_mask: u64,
        del_label_mask: u64,
        gate_mask: u64,
    ) -> io::Result<()> {
        let tasks: HashMap<_, i32, u32> = hash_map_from_fd(&self.cap_task_fd)?;
        let states: HashMap<_, u32, CapState> = hash_map_from_fd(&self.cap_state_fd)?;
        let caller_domain = map_get(&tasks, &caller_pid, "lookup caller domain")?;
        let source = map_get(&states, &caller_domain, "lookup caller cap_state")?;
        let target = map_get(&states, &target_id, "lookup target cap_state")?;
        let target_mask = Self::append_target_mask(caller_domain, target_id, &target);
        if target_mask & source.target_mask == 0 {
            return Err(err(format!(
                "caller domain {caller_domain} cannot target runtime domain {target_id}"
            )));
        }

        let mut needed = required_mask;
        if add_label_mask != 0 {
            needed |= AUTH_ADD_LABEL;
        }
        if del_label_mask != 0 {
            needed |= AUTH_DECLASSIFY;
        }
        if gate_mask != 0 {
            needed |= AUTH_REQUIRE_GATE;
        }
        if needed & !source.authority_mask != 0 {
            return Err(err(format!(
                "caller domain {caller_domain} lacks runtime authority 0x{:x}",
                needed & !source.authority_mask
            )));
        }
        let label_bits = add_label_mask | del_label_mask;
        if label_bits & !source.label_mask != 0 {
            return Err(err(format!(
                "caller domain {caller_domain} lacks label authority 0x{:x}",
                label_bits & !source.label_mask
            )));
        }
        Ok(())
    }

    /// Append a precompiled policy delta through the kernel-admitted runtime path.
    ///
    /// Each update and rule is admitted by the BPF capability checker using the
    /// submitting pid's bound state. Updates that delete labels require
    /// `AUTH_DECLASSIFY` and label authority over every deleted bit, so runtime
    /// declassification is domain-local instead of a way to clear inherited
    /// higher-authority labels.
    pub fn append_policy_delta(
        &self,
        caller_pid: i32,
        target_id: u32,
        delta_blob: &[u8],
    ) -> io::Result<()> {
        self.append_policy_delta_with_rule_id_base(caller_pid, target_id, 0, delta_blob)
    }

    /// Same as `append_policy_delta`, but offsets appended rule ids before
    /// submission so userspace metadata can remain aligned with kernel events.
    pub fn append_policy_delta_with_rule_id_base(
        &self,
        caller_pid: i32,
        target_id: u32,
        rule_id_base: u32,
        delta_blob: &[u8],
    ) -> io::Result<()> {
        if caller_pid <= 0 || target_id == 0 {
            return Err(err("caller_pid and target_id must both be set"));
        }
        if delta_blob.len() != std::mem::size_of::<CConfig>() {
            return Err(err(format!(
                "delta config size mismatch: got {}, expected {}",
                delta_blob.len(),
                std::mem::size_of::<CConfig>()
            )));
        }
        let cfg = boxed_config_from_bytes(delta_blob);
        validate_config(&cfg)?;
        if cfg.rules.iter().take(cfg.n_rules as usize).any(|rule| {
            rule.op == OP_UNLINK
                || (rule.op == OP_WRITE && cstr(&rule.target).starts_with('/'))
                || (matches!(rule.op, OP_OPEN | OP_WRITE) && rule.cond_kind == C_TARGET_ONE_OF)
        }) {
            return Err(err(
                "unlink rules, absolute write rules, and file target sets require V1 immutable snapshot or single-rule patch staging so the trusted control plane can materialize filesystem identity anchors",
            ));
        }
        validate_supported_features(&cfg, self.policy_features, "runtime policy delta")?;

        let _guard = self
            .append_lock
            .lock()
            .map_err(|e| err(format!("append lock poisoned: {e}")))?;
        let _file_guard = self.lock_append_file()?;
        let updates_before = self.count_slot(1)?;
        let rules_before = self.count_slot(0)?;
        if updates_before as usize + cfg.n_updates as usize > MAX_UPDATES {
            return Err(err(format!(
                "runtime policy delta has {} updates but only {} update slots remain",
                cfg.n_updates,
                MAX_UPDATES.saturating_sub(updates_before as usize)
            )));
        }
        if rules_before as usize + cfg.n_rules as usize > MAX_RULES {
            return Err(err(format!(
                "runtime policy delta has {} rules but only {} rule slots remain",
                cfg.n_rules,
                MAX_RULES.saturating_sub(rules_before as usize)
            )));
        }

        for i in 0..cfg.n_updates {
            let entry = cfg.updates[i as usize];
            self.precheck_append_authority(
                caller_pid,
                target_id,
                0,
                entry.add,
                entry.del,
                entry.gates | entry.invals,
            )
            .map_err(|e| err(format!("runtime policy delta update[{i}] rejected: {e}")))?;
        }

        for i in 0..cfg.n_rules {
            self.precheck_append_authority(caller_pid, target_id, AUTH_BIND_RULE, 0, 0, 0)
                .map_err(|e| err(format!("runtime policy delta rule[{i}] rejected: {e}")))?;
        }

        let policy_before = self.cap_policy_mask(target_id)?;
        let submitted = (|| -> io::Result<()> {
            for i in 0..cfg.n_updates {
                let entry = cfg.updates[i as usize];
                self.submit_expect_count(
                    &AppendUpdate {
                        tag: CAP_REQ_APPEND_UPDATE,
                        caller_pid,
                        target_id,
                        new_scope_id: 0,
                        required_mask: 0,
                        entry,
                    },
                    1,
                    updates_before + i,
                    &format!("runtime policy delta update[{i}]"),
                )?;
            }

            for i in 0..cfg.n_rules {
                let mut entry = cfg.rules[i as usize];
                entry.rule_id = entry.rule_id.saturating_add(rule_id_base);
                self.submit_expect_count(
                    &AppendRule {
                        tag: CAP_REQ_APPEND_RULE,
                        caller_pid,
                        target_id,
                        new_scope_id: 0,
                        required_mask: AUTH_BIND_RULE,
                        entry,
                    },
                    0,
                    rules_before + i,
                    &format!("runtime policy delta rule[{i}]"),
                )?;
            }
            Ok(())
        })();

        if let Err(e) = submitted {
            let rollback =
                self.restore_append_state(target_id, rules_before, updates_before, policy_before);
            if let Err(rollback_err) = rollback {
                return Err(err(format!(
                    "{e}; failed to roll back partial runtime policy delta: {rollback_err}"
                )));
            }
            return Err(err(format!(
                "{e}; rolled back partial runtime policy delta"
            )));
        }

        Ok(())
    }
}

fn cstr(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn decode(e: &Event) -> Violation {
    let target = if e.conn_ip != 0 {
        let ip = e.conn_ip; // network order: bytes are a.b.c.d in memory
        format!(
            "{}.{}.{}.{}",
            ip & 0xff,
            (ip >> 8) & 0xff,
            (ip >> 16) & 0xff,
            (ip >> 24) & 0xff
        )
    } else {
        cstr(&e.filename)
    };
    let provenance = if e.prov_label != 0 {
        let target = if e.prov_ip != 0 {
            let ip = e.prov_ip;
            format!(
                "{}.{}.{}.{}",
                ip & 0xff,
                (ip >> 8) & 0xff,
                (ip >> 16) & 0xff,
                (ip >> 24) & 0xff
            )
        } else {
            cstr(&e.prov_target)
        };
        Some(Provenance {
            label: e.prov_label,
            timestamp_ns: e.prov_timestamp_ns,
            pid: e.prov_pid,
            op: e.prov_op,
            target,
        })
    } else {
        None
    };
    Violation {
        effect: e.effect,
        blocked: e.blocked != 0,
        killed: e.killed != 0,
        comm: cstr(&e.comm),
        pid: e.pid,
        ppid: e.ppid,
        target,
        rule_id: e.taint_rule_id,
        op: e.op,
        domain_id: e.domain_id,
        session_root: e.session_root,
        tool_call_tag: e.tool_call_tag,
        label: e.taint_label,
        matched_label: e.matched_label,
        matched_labels: e.matched_labels,
        provenance,
        timestamp_ns: e.timestamp_ns,
        policy_snapshot_id: e.policy_snapshot_id,
        policy_epoch: e.policy_epoch,
        policy_digest: e.policy_digest,
        rule_uid: e.rule_uid,
        source_rule_id: e.source_rule_id,
        rule_revision: e.rule_revision,
        rule_digest: e.rule_digest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EFFECT_NOTIFY: u8 = 0;
    const EFFECT_KILL: u8 = 2;

    // The Rust ABI mirror must match the C struct sizes the object was built
    // with. These are the documented sizes from bpf/taint.h.
    #[test]
    fn abi_sizes() {
        assert_eq!(std::mem::size_of::<ProcState>(), 16);
        assert_eq!(std::mem::size_of::<CapState>(), 56);
        assert_eq!(std::mem::size_of::<DeltaRequest>(), 48);
        // CConfig mirrors bpf/taint.h exactly:
        // 8-byte header + 320 taint_update entries + 128 taint_rule entries.
        assert_eq!(std::mem::align_of::<CConfig>(), 8);
        assert_eq!(std::mem::size_of::<CUpdate>(), 208);
        assert_eq!(std::mem::size_of::<CRule>(), 5_280);
        assert_eq!(std::mem::size_of::<CConfig>(), 742_408);
        assert_eq!(std::mem::align_of::<Event>(), 8);
        assert_eq!(std::mem::size_of::<Event>(), 448);
    }

    #[test]
    fn config_accepts_exact_exec_target_set() {
        let mut cfg = boxed_config_zeroed();
        cfg.n_rules = 1;
        cfg.rules[0].op = OP_EXEC;
        cfg.rules[0].m = M_ANY;
        cfg.rules[0].cond_kind = C_TARGET_ONE_OF;
        cfg.rules[0].cond_match = M_EXACT;
        cfg.rules[0].cond_count = 2;
        for (index, identity) in ["task-agent", "pytest"].into_iter().enumerate() {
            let offset = index * 32;
            cfg.rules[0].cond_pat[0][offset..offset + identity.len()]
                .copy_from_slice(identity.as_bytes());
            cfg.rules[0].cond_anchor_ino[index] =
                packed_exec_identity_hash(packed_exec_identity(&cfg.rules[0], index));
        }
        validate_config(&cfg).expect("exec target set should be admitted");
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn linux_device_number_is_encoded_like_inode_superblock_dev() {
        #[cfg(target_os = "linux")]
        {
            let user_dev = libc::makedev(8, 48) as u64;
            assert_eq!(
                kernel_device_id(user_dev, "test device").unwrap(),
                0x0080_0030
            );
        }
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn unlink_snapshot_materializes_exact_parent_identity_and_basename() {
        use std::os::unix::fs::MetadataExt;

        let root = std::env::temp_dir().join(format!(
            "actplane-unlink-anchor-exact-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("create exact anchor root");
        let target = root.join("target.txt");
        let mut rule: CRule = unsafe { std::mem::zeroed() };
        rule.op = OP_UNLINK;
        rule.m = M_EXACT;
        set_cstr(&mut rule.target, target.to_string_lossy().as_ref());

        materialize_v1_unlink_rule(&mut rule, "test unlink exact")
            .expect("materialize exact anchor");

        let metadata = std::fs::metadata(&root).expect("stat exact anchor root");
        assert_eq!(rule.path_anchor_kind, PATH_ANCHOR_EXACT_PARENT);
        assert_eq!(rule.path_anchor_ino, metadata.ino());
        assert_eq!(
            rule.path_anchor_dev,
            kernel_device_id(metadata.dev(), "test unlink exact").unwrap()
        );
        assert_eq!(cstr(&rule.target), target.to_string_lossy());
        assert_ne!(rule.path_anchor_name_hash, 0);
        let _ = std::fs::remove_dir(&root);
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn open_and_write_snapshots_materialize_exact_target_identity() {
        use std::os::unix::fs::MetadataExt;

        let root = std::env::temp_dir().join(format!(
            "actplane-write-anchor-exact-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("create write anchor root");
        let target = root.join("target.txt");
        let metadata = std::fs::metadata(&root).expect("stat write anchor root");
        for (op, context) in [(OP_OPEN, "test open exact"), (OP_WRITE, "test write exact")] {
            let mut rule: CRule = unsafe { std::mem::zeroed() };
            rule.op = op;
            rule.m = M_EXACT;
            set_cstr(&mut rule.target, target.to_string_lossy().as_ref());

            materialize_v1_open_write_rule(&mut rule, context)
                .expect("materialize open/write anchor");

            assert_eq!(rule.path_anchor_kind, PATH_ANCHOR_EXACT_PARENT);
            assert_eq!(rule.path_anchor_ino, metadata.ino());
            assert_eq!(
                rule.path_anchor_dev,
                kernel_device_id(metadata.dev(), context).unwrap()
            );
            assert_ne!(rule.path_anchor_name_hash, 0);
            assert_eq!(cstr(&rule.target), target.to_string_lossy());
        }
        let _ = std::fs::remove_dir(&root);
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn open_and_write_snapshots_materialize_every_target_one_of_identity() {
        use std::os::unix::fs::MetadataExt;

        let root =
            std::env::temp_dir().join(format!("actplane-write-target-set-{}", std::process::id()));
        std::fs::create_dir_all(&root).expect("create target set root");
        let first = root.join("first.txt");
        let second = root.join("second.txt");
        let metadata = std::fs::metadata(&root).expect("stat target set root");
        for (op, context) in [
            (OP_OPEN, "test open target set"),
            (OP_WRITE, "test write target set"),
        ] {
            let mut rule: CRule = unsafe { std::mem::zeroed() };
            rule.op = op;
            rule.m = M_PREFIX;
            rule.cond_kind = C_TARGET_ONE_OF;
            rule.cond_match = M_EXACT;
            rule.cond_count = 2;
            set_cstr(&mut rule.target, &format!("{}/", root.display()));
            set_cstr(&mut rule.cond_pat[0], first.to_string_lossy().as_ref());
            set_cstr(&mut rule.cond_pat[1], second.to_string_lossy().as_ref());

            materialize_v1_open_write_rule(&mut rule, context)
                .expect("materialize target set anchors");

            for index in 0..2 {
                assert_eq!(rule.cond_anchor_kind[index], PATH_ANCHOR_EXACT_PARENT);
                assert_eq!(rule.cond_anchor_ino[index], metadata.ino());
                assert_ne!(rule.cond_anchor_name_hash[index], 0);
            }
            assert_ne!(rule.cond_anchor_name_hash[0], rule.cond_anchor_name_hash[1]);
        }
        let _ = std::fs::remove_dir(&root);
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn unlink_snapshot_materializes_workspace_exception_identity() {
        use std::os::unix::fs::MetadataExt;

        let workspace = std::env::temp_dir().join(format!(
            "actplane-unlink-anchor-prefix-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&workspace).expect("create prefix anchor root");
        let workspace_prefix = format!("{}/", workspace.display());
        let mut rule: CRule = unsafe { std::mem::zeroed() };
        rule.op = OP_UNLINK;
        rule.m = M_PREFIX;
        rule.cond_kind = C_TARGET;
        rule.cond_match = M_PREFIX;
        set_cstr(&mut rule.target, "/");
        set_cstr(&mut rule.cond_pat[0], &workspace_prefix);

        materialize_v1_unlink_rule(&mut rule, "test unlink boundary")
            .expect("materialize boundary anchors");

        let metadata = std::fs::metadata(&workspace).expect("stat workspace anchor");
        assert_eq!(rule.path_anchor_kind, PATH_ANCHOR_ANY);
        assert_eq!(rule.cond_anchor_kind[0], PATH_ANCHOR_PREFIX_ROOT);
        assert_eq!(rule.cond_anchor_ino[0], metadata.ino());
        assert_eq!(
            rule.cond_anchor_dev[0],
            kernel_device_id(metadata.dev(), "test unlink boundary").unwrap()
        );
        let _ = std::fs::remove_dir(&workspace);
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn unlink_snapshot_rejects_ambiguous_prefix_without_directory_separator() {
        let root = std::env::temp_dir().join(format!(
            "actplane-unlink-anchor-invalid-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("create invalid anchor root");
        let mut rule: CRule = unsafe { std::mem::zeroed() };
        rule.op = OP_UNLINK;
        rule.m = M_PREFIX;
        set_cstr(&mut rule.target, root.to_string_lossy().as_ref());

        let error = materialize_v1_unlink_rule(&mut rule, "test unlink prefix")
            .expect_err("ambiguous prefix must fail closed");
        assert!(error.to_string().contains("ending in '/'"));
        let _ = std::fs::remove_dir(&root);
    }

    #[test]
    fn duplicated_control_fds_are_close_on_exec() {
        let file = std::fs::File::open("/dev/null").expect("open /dev/null");
        let owned: OwnedFd = file.into();
        let dup = dup_owned_fd(&owned).expect("dup cloexec fd");

        let flags = unsafe { libc::fcntl(dup.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0, "F_GETFD failed: {}", io::Error::last_os_error());
        assert_ne!(
            flags & libc::FD_CLOEXEC,
            0,
            "duplicated control fd must not leak across exec"
        );
    }

    #[test]
    fn object_is_aligned_elf() {
        let b = object_bytes();
        assert_eq!(b.as_ptr() as usize % 8, 0, "object must be 8-aligned");
        assert_eq!(&b[..4], b"\x7fELF");

        assert_eq!(legacy_object_bytes().as_ptr() as usize % 8, 0);
        assert_eq!(&legacy_object_bytes()[..4], b"\x7fELF");
    }

    #[test]
    fn object_has_capability_user_ringbuf_path() {
        let b = object_bytes();
        for name in [
            b"cap_req".as_slice(),
            b"cap_state".as_slice(),
            b"cap_task".as_slice(),
            b"cap_pid_alias".as_slice(),
            b"cap_pidns_config".as_slice(),
            b"cap_policy".as_slice(),
            b"audit_call".as_slice(),
            b"te_engine_meta".as_slice(),
            b"cap_drain_tick".as_slice(),
            b"cap_pid_alias_tick".as_slice(),
            b"trace_read".as_slice(),
            b"trace_read_exit".as_slice(),
            b"trace_write".as_slice(),
            b"trace_write_exit".as_slice(),
            b"trace_sendto".as_slice(),
            b"trace_recvfrom".as_slice(),
            b"trace_sendmsg".as_slice(),
            b"trace_recvmsg".as_slice(),
            b"trace_connect_exit".as_slice(),
            b"trace_close".as_slice(),
            b"trace_dup".as_slice(),
            b"trace_fcntl".as_slice(),
            b"trace_pipe".as_slice(),
            b"trace_socketpair".as_slice(),
            b"trace_bind".as_slice(),
            b"trace_accept".as_slice(),
            b"trace_sendfile64".as_slice(),
            b"trace_copy_file_range".as_slice(),
            b"trace_splice".as_slice(),
            b"enforce_socket_recvmsg".as_slice(),
            b"ts_fd".as_slice(),
            b"ts_sockfd".as_slice(),
            b"ts_connectpend".as_slice(),
            b"ts_iopend".as_slice(),
            b"ts_duppend".as_slice(),
            b"ts_fdcopypend".as_slice(),
            b"ts_pipepend".as_slice(),
            b"ts_socketpairpend".as_slice(),
            b"ts_unixsockpend".as_slice(),
            b"ts_acceptpend".as_slice(),
            b"stdio:stdin".as_slice(),
            b"stdio:stdout".as_slice(),
            b"ts_updates".as_slice(),
            b"ts_rules".as_slice(),
            b"te_snapshot_updates".as_slice(),
            b"te_snapshot_rules".as_slice(),
            b"te_staged_snapshots".as_slice(),
            b"te_active_snapshots".as_slice(),
            b"te_staged_rule_patches".as_slice(),
            b"te_active_rule_patches".as_slice(),
            b"te_active_rule_patch_masks".as_slice(),
            b"ts_proc_domains".as_slice(),
            b"ts_exit_gates".as_slice(),
            b"exec_tail".as_slice(),
            b"exec_tp_update_simple".as_slice(),
            b"exec_tp_update_prefix".as_slice(),
            b"exec_tp_rule_simple".as_slice(),
            b"exec_tp_rule_complex".as_slice(),
        ] {
            assert!(
                b.windows(name.len()).any(|w| w == name),
                "object should contain {}",
                String::from_utf8_lossy(name)
            );
        }
    }

    #[test]
    fn default_hook_budget_keeps_advanced_tracepoints_off() {
        fn spec(name: &str) -> &'static TracepointSpec {
            TRACEPOINTS
                .iter()
                .find(|s| s.name == name)
                .expect("tracepoint spec")
        }

        let empty = HookBudget {
            features: 0,
            file_write: false,
            advanced_tracepoints: false,
            lsm_rule_hooks: false,
        };
        assert!(tracepoint_needed(spec("handle_fork"), empty, false));
        assert!(!tracepoint_needed(spec("handle_exec"), empty, false));
        assert!(tracepoint_needed(spec("handle_exec_args"), empty, false));
        assert!(tracepoint_needed(spec("handle_exit"), empty, false));
        assert!(tracepoint_needed(spec("cap_drain_tick"), empty, false));
        assert!(tracepoint_needed(spec("cap_pid_alias_tick"), empty, false));
        assert!(!tracepoint_needed(spec("trace_openat"), empty, false));
        assert!(!tracepoint_needed(spec("trace_mmap"), empty, false));
        assert!(!tracepoint_needed(spec("trace_recvmsg"), empty, false));

        let file = HookBudget {
            features: FEAT_FILE_FLOW,
            file_write: false,
            advanced_tracepoints: false,
            lsm_rule_hooks: false,
        };
        assert!(tracepoint_needed(spec("trace_openat"), file, false));
        assert!(tracepoint_needed(spec("trace_read_exit"), file, false));
        assert!(tracepoint_needed(spec("trace_unlink"), file, false));
        assert!(tracepoint_needed(
            spec("trace_rename_exit_flow"),
            file,
            false
        ));
        assert!(!tracepoint_needed(spec("trace_rename_exit"), file, false));
        assert!(tracepoint_needed(spec("trace_rename_exit"), file, true));
        assert!(!tracepoint_needed(
            spec("trace_rename_exit_flow"),
            file,
            true
        ));
        assert!(!tracepoint_needed(spec("trace_pipe"), file, false));
        assert!(!tracepoint_needed(spec("trace_mmap"), file, false));

        let file_with_write_rule = HookBudget {
            features: FEAT_FILE_FLOW | FEAT_WRITE_RULES,
            ..file
        };
        assert!(tracepoint_needed(
            spec("trace_rename_exit"),
            file_with_write_rule,
            false
        ));
        assert!(!tracepoint_needed(
            spec("trace_rename_exit_flow"),
            file_with_write_rule,
            false
        ));

        let advanced_file = HookBudget {
            advanced_tracepoints: true,
            ..file
        };
        assert!(tracepoint_needed(spec("trace_pipe"), advanced_file, false));
        assert!(tracepoint_needed(spec("trace_mmap"), advanced_file, false));
        assert!(tracepoint_needed(
            spec("trace_recvmsg"),
            advanced_file,
            false
        ));
    }

    #[test]
    fn file_flow_does_not_enable_lsm_file_hooks_without_block_file() {
        assert!(lsm_needed(
            "enforce_task_kill",
            false,
            false,
            false,
            false,
            false
        ));
        assert!(lsm_needed(
            "enforce_ptrace_access_check",
            false,
            false,
            false,
            false,
            false
        ));
        assert!(lsm_needed(
            "enforce_bpf_syscall",
            false,
            false,
            false,
            false,
            false
        ));
        assert!(!lsm_needed(
            "enforce_file_permission",
            false,
            false,
            false,
            false,
            false
        ));
        assert!(!lsm_needed(
            "enforce_mmap_file",
            false,
            false,
            false,
            false,
            true
        ));
        assert!(lsm_needed(
            "enforce_file_permission",
            false,
            true,
            false,
            false,
            false
        ));
        assert!(lsm_needed(
            "enforce_mmap_file",
            false,
            true,
            false,
            false,
            true
        ));

        for name in [
            "enforce_path_mknod",
            "enforce_path_mkdir",
            "enforce_path_symlink",
            "enforce_path_link",
        ] {
            assert!(!lsm_needed(name, false, false, false, false, false));
            assert!(lsm_needed(name, false, true, false, false, false));
            assert!(LSM_PROGS.iter().any(|(program, _)| *program == name));
        }
    }

    #[test]
    fn file_delta_requires_file_flow_budget() {
        let mut cfg = boxed_config_zeroed();
        cfg.n_updates = 1;
        cfg.updates[0].op = OP_OPEN;
        cfg.updates[0].m = 3; // TAINT_MATCH_ANY
        cfg.updates[0].add = 1;

        let err = validate_supported_features(&cfg, 0, "runtime policy delta")
            .expect_err("file source should require file-flow budget");
        assert!(
            err.to_string().contains("file source or sink hooks"),
            "{err}"
        );
        assert!(
            err.to_string().contains("ACTPLANE_RESERVE_FILE_FLOW=1"),
            "{err}"
        );
        assert!(
            err.to_string()
                .contains("MCP/watch/child-run already reserve file-flow"),
            "{err}"
        );
        validate_supported_features(&cfg, FEAT_FILE_FLOW, "runtime policy delta")
            .expect("file-flow budget admits file source");
    }

    #[test]
    fn block_delta_requires_matching_lsm_hook_profile() {
        let mut cfg = boxed_config_zeroed();
        cfg.n_rules = 1;
        cfg.rules[0].op = OP_EXEC;
        cfg.rules[0].effect = EFFECT_BLOCK;

        let err = validate_supported_features(&cfg, 0, "runtime policy delta")
            .expect_err("block exec should require bprm hook profile");
        assert!(err.to_string().contains("exec block hooks"), "{err}");
        assert!(
            err.to_string()
                .contains("block deltas require matching BPF-LSM hooks"),
            "{err}"
        );
        assert!(
            err.to_string()
                .contains("runtime policy deltas cannot attach new hooks"),
            "{err}"
        );
        validate_supported_features(&cfg, FEAT_BLOCK_EXEC, "runtime policy delta")
            .expect("block exec budget admits block exec rule");
    }

    #[test]
    fn path_matcher_delta_error_explains_loaded_policy_requirement() {
        let mut cfg = boxed_config_zeroed();
        cfg.n_rules = 1;
        cfg.rules[0].op = OP_OPEN;
        cfg.rules[0].m = M_CONTAINS;

        let err = validate_supported_features(&cfg, FEAT_FILE_FLOW, "runtime policy delta")
            .expect_err("path contains should require initial matcher support");
        let text = err.to_string();
        assert!(text.contains("path contains matches"), "{text}");
        assert!(
            text.contains("not expensive file sink matcher classes"),
            "{text}"
        );
        assert!(text.contains("missing=0x"), "{text}");
        validate_supported_features(&cfg, ALL_POLICY_FEATURES, "runtime policy delta")
            .expect("full policy feature budget admits path matcher rule");
    }

    #[test]
    fn singleton_reservation_includes_explicit_policy_matcher_classes() {
        let mut cfg = boxed_config_zeroed();
        cfg.n_rules = 1;
        cfg.rules[0].op = OP_WRITE;
        cfg.rules[0].m = M_CONTAINS;
        cfg.rules[0].effect = EFFECT_BLOCK;
        let blob = config_blob(&cfg);

        let reserve = HookReserve::full_profile_for_policies(&[blob.as_slice()])
            .expect("reserve explicit singleton policy features");
        let empty = boxed_config_zeroed();
        let budget = HookBudget::from_config(&empty, reserve);

        assert_ne!(budget.features & FEAT_WRITE_RULES, 0);
        assert_ne!(budget.features & FEAT_PATH_CONTAINS, 0);
        assert_ne!(budget.features & FEAT_FILE_FLOW, 0);
        assert_ne!(budget.features & FEAT_BLOCK_FILE, 0);
        validate_supported_features(&cfg, budget.features, "singleton policy")
            .expect("reserved singleton admits the policy it was created for");
    }

    #[test]
    fn snapshot_reservation_includes_basic_file_flow() {
        let mut cfg = boxed_config_zeroed();
        cfg.n_updates = 2;
        cfg.updates[0].op = OP_OPEN;
        cfg.updates[0].m = M_PREFIX;
        cfg.updates[0].add = 1;
        set_cstr(&mut cfg.updates[0].target, "/tmp/source/");
        cfg.updates[1].op = OP_WRITE;
        cfg.updates[1].m = M_PREFIX;
        cfg.updates[1].invals = 1;
        set_cstr(&mut cfg.updates[1].target, "/tmp/work/");
        let blob = config_blob(&cfg);

        let reserve = HookReserve::snapshot_profile_for_policies(&[blob.as_slice()])
            .expect("reserve basic file flow for immutable snapshots");
        let empty = boxed_config_zeroed();
        let budget = HookBudget::from_config(&empty, reserve);

        assert!(reserve.file_flow);
        assert!(reserve.file_write_paths);
        assert!(!reserve.block_file);
        assert_ne!(budget.features & FEAT_FILE_FLOW, 0);
        assert_eq!(budget.features & FEAT_BLOCK_FILE, 0);
        validate_supported_features(&cfg, budget.features, "singleton policy")
            .expect("reserved snapshot profile admits basic file flow");
    }

    #[test]
    fn snapshot_kill_file_rule_reserves_lsm_file_hooks() {
        let mut cfg = boxed_config_zeroed();
        cfg.n_rules = 1;
        cfg.rules[0].op = OP_OPEN;
        cfg.rules[0].m = M_EXACT;
        cfg.rules[0].effect = 2; // TEFFECT_KILL
        set_cstr(&mut cfg.rules[0].target, "/tmp/prod.db");
        let blob = config_blob(&cfg);

        let reserve = HookReserve::snapshot_profile_for_policies(&[blob.as_slice()])
            .expect("reserve LSM hooks for snapshot KILL file rule");
        let empty = boxed_config_zeroed();
        let budget = HookBudget::from_config(&empty, reserve);

        assert!(reserve.block_file);
        assert_ne!(budget.features & FEAT_BLOCK_FILE, 0);
        assert!(lsm_needed(
            "enforce_file_open",
            false,
            true,
            false,
            false,
            false
        ));
        validate_supported_features(&cfg, budget.features, "singleton policy")
            .expect("reserved snapshot profile admits KILL file rule");
    }

    #[test]
    fn singleton_reservation_rejects_malformed_policy_blob() {
        let err = HookReserve::full_profile_for_policies(&[&[0u8; 8]])
            .expect_err("short singleton policy blob must fail closed");
        assert!(err.to_string().contains("config size mismatch"), "{err}");
    }

    #[test]
    fn argv_sensitive_exec_delta_uses_always_on_exec_tracepoint() {
        let mut cfg = boxed_config_zeroed();
        cfg.n_rules = 1;
        cfg.rules[0].op = OP_EXEC;
        cfg.rules[0].effect = EFFECT_BLOCK;
        set_cstr(&mut cfg.rules[0].arg, "commit");

        assert_eq!(config_features(&cfg) & FEAT_BLOCK_EXEC, 0);
        validate_supported_features(&cfg, 0, "runtime policy delta")
            .expect("argv-sensitive exec matching is handled by the always-on exec tracepoint");
    }

    #[test]
    fn child_domain_state_is_monotonic_subset() {
        let parent = CapState {
            scope_id: 2,
            authority_mask: AUTH_BIND_RULE | AUTH_ADD_LABEL | AUTH_NARROW_SCOPE,
            target_mask: TARGET_CHILD,
            label_mask: 0b1010,
            ..CapState::default()
        };
        let child = child_domain_state(
            &parent,
            ChildDomainSpec {
                parent_pid: 100,
                parent_id: 100,
                child_id: 101,
                pid: 200,
                scope_id: 3,
                labels: 0b0010,
                authority_mask: AUTH_BIND_RULE,
                target_mask: TARGET_SELF,
                label_mask: 0b1000,
                ..ChildDomainSpec::default()
            },
        )
        .expect("valid child domain");
        assert_eq!(child.parent, 100);
        assert_eq!(child.scope_id, 3);
        assert_eq!(child.labels, 0b0010);
        assert_eq!(child.authority_mask, AUTH_BIND_RULE);
        assert_eq!(child.target_mask, TARGET_SELF);
        assert_eq!(child.label_mask, 0b1000);
    }

    #[test]
    fn child_domain_state_rejects_authority_widening() {
        let parent = CapState {
            scope_id: 4,
            authority_mask: AUTH_BIND_RULE,
            target_mask: TARGET_CHILD,
            label_mask: 0b0001,
            ..CapState::default()
        };
        let base = ChildDomainSpec {
            parent_pid: 100,
            parent_id: 100,
            child_id: 101,
            pid: 200,
            scope_id: 5,
            authority_mask: AUTH_BIND_RULE,
            target_mask: TARGET_SELF,
            ..ChildDomainSpec::default()
        };

        assert!(child_domain_state(
            &CapState {
                target_mask: 0,
                ..parent
            },
            base
        )
        .is_err());
        assert!(child_domain_state(
            &CapState {
                authority_mask: 0,
                ..parent
            },
            base
        )
        .is_err());
        assert!(child_domain_state(
            &parent,
            ChildDomainSpec {
                scope_id: 3,
                ..base
            }
        )
        .is_err());
        assert!(child_domain_state(
            &parent,
            ChildDomainSpec {
                authority_mask: AUTH_BIND_RULE | AUTH_ADD_LABEL,
                ..base
            }
        )
        .is_err());
        assert!(child_domain_state(
            &parent,
            ChildDomainSpec {
                labels: 0b0010,
                ..base
            }
        )
        .is_err());
    }

    #[test]
    fn append_struct_layout() {
        assert_eq!(
            std::mem::size_of::<AppendUpdate>(),
            24 + std::mem::size_of::<CUpdate>()
        );
        assert_eq!(
            std::mem::size_of::<AppendRule>(),
            24 + std::mem::size_of::<CRule>()
        );
    }

    #[test]
    fn cap_policy_mask_tracks_full_rule_index_range() {
        let mut mask = CapPolicyMask::default();
        policy_mask_set(&mut mask, 0);
        policy_mask_set(&mut mask, 63);
        policy_mask_set(&mut mask, 64);
        policy_mask_set(&mut mask, MAX_RULES - 1);

        assert_eq!(mask.lo, 1 | (1u64 << 63));
        assert_eq!(mask.hi, 1 | (1u64 << 63));
    }

    fn set_cstr<const N: usize>(dst: &mut [u8; N], s: &str) {
        let bytes = s.as_bytes();
        let n = bytes.len().min(N.saturating_sub(1));
        dst[..n].copy_from_slice(&bytes[..n]);
    }

    fn config_blob(cfg: &CConfig) -> Vec<u8> {
        unsafe {
            std::slice::from_raw_parts(
                cfg as *const CConfig as *const u8,
                std::mem::size_of::<CConfig>(),
            )
            .to_vec()
        }
    }

    fn empty_config_blob() -> Vec<u8> {
        let cfg = boxed_config_zeroed();
        config_blob(&cfg)
    }

    fn notify_exec_config_blob(name: &str) -> Vec<u8> {
        let mut cfg = boxed_config_zeroed();
        cfg.n_rules = 1;
        cfg.rules[0].op = OP_EXEC;
        cfg.rules[0].m = 0; // TAINT_MATCH_EXACT
        cfg.rules[0].effect = EFFECT_NOTIFY;
        cfg.rules[0].rule_id = 0;
        set_cstr(&mut cfg.rules[0].target, name);
        config_blob(&cfg)
    }

    fn block_write_config_blob(path: &str, rule_id: u32) -> Vec<u8> {
        assert!(path.len() < PAT, "test write path too long for CRule");
        let mut cfg = boxed_config_zeroed();
        cfg.n_rules = 1;
        cfg.rules[0].op = OP_WRITE;
        cfg.rules[0].m = 0; // TAINT_MATCH_EXACT
        cfg.rules[0].effect = EFFECT_BLOCK;
        cfg.rules[0].rule_id = rule_id;
        set_cstr(&mut cfg.rules[0].target, path);
        config_blob(&cfg)
    }

    fn block_write_patchable_config_blob(
        path: &str,
        rule_id: u32,
        source_rule_id: u32,
        source_rule_digest: u64,
    ) -> Vec<u8> {
        assert!(path.len() < PAT, "test write path too long for CRule");
        let mut cfg = boxed_config_zeroed();
        cfg.n_rules = 1;
        cfg.rules[0] = block_write_patch_rule(path, rule_id, source_rule_id, 0, source_rule_digest);
        config_blob(&cfg)
    }

    fn block_write_patchable_two_clause_config_blob(
        first: &str,
        second: &str,
        rule_id: u32,
        source_rule_id: u32,
        source_rule_digest: u64,
    ) -> Vec<u8> {
        let mut cfg = boxed_config_zeroed();
        cfg.n_rules = 2;
        cfg.rules[0] =
            block_write_patch_rule(first, rule_id, source_rule_id, 0, source_rule_digest);
        cfg.rules[1] =
            block_write_patch_rule(second, rule_id, source_rule_id, 0, source_rule_digest);
        cfg.rules[1].source_rule_ordinal = 1;
        config_blob(&cfg)
    }

    fn block_write_patch_rule(
        path: &str,
        rule_id: u32,
        source_rule_id: u32,
        source_rule_slot: u16,
        source_rule_digest: u64,
    ) -> CRule {
        patch_rule(
            OP_WRITE,
            path,
            0,
            rule_id,
            source_rule_id,
            source_rule_slot,
            source_rule_digest,
        )
    }

    fn patch_rule(
        op: u8,
        target: &str,
        ipv4: u32,
        rule_id: u32,
        source_rule_id: u32,
        source_rule_slot: u16,
        source_rule_digest: u64,
    ) -> CRule {
        assert!(target.len() < PAT, "test target too long for CRule");
        let mut rule: CRule = unsafe { std::mem::zeroed() };
        rule.op = op;
        rule.m = if op == OP_CONNECT { M_ANY } else { M_EXACT };
        rule.effect = EFFECT_BLOCK;
        rule.rule_id = rule_id;
        rule.source_rule_id = source_rule_id;
        rule.source_rule_slot = source_rule_slot;
        rule.source_rule_ordinal = 0;
        rule.source_rule_digest = source_rule_digest;
        rule.ipv4 = ipv4;
        rule.ipv4_mask = if op == OP_CONNECT { u32::MAX } else { 0 };
        set_cstr(&mut rule.target, target);
        rule
    }

    fn all_patchable_ops_config_blob() -> Vec<u8> {
        let mut cfg = boxed_config_zeroed();
        cfg.n_rules = 5;
        for (index, op) in [OP_EXEC, OP_OPEN, OP_WRITE, OP_UNLINK, OP_CONNECT]
            .into_iter()
            .enumerate()
        {
            cfg.rules[index] = patch_rule(
                op,
                "__actplane_patch_reserve__",
                127u32 | (1u32 << 24),
                800 + index as u32,
                800 + index as u32,
                index as u16,
                0x8000 + index as u64,
            );
        }
        config_blob(&cfg)
    }

    fn rule_patch_benchmark_config_blob(
        rule_count: usize,
        first_target: &str,
        first_digest: u64,
    ) -> Vec<u8> {
        assert!((1..=MAX_RULES).contains(&rule_count));
        let mut cfg = boxed_config_zeroed();
        cfg.n_rules = rule_count as u32;
        for index in 0..rule_count {
            let target = if index == 0 {
                first_target.to_string()
            } else {
                format!("__actplane_bench_never_{index:03}")
            };
            cfg.rules[index] = block_write_patch_rule(
                &target,
                1000 + index as u32,
                index as u32 + 1,
                index as u16,
                if index == 0 {
                    first_digest
                } else {
                    0x9000 + index as u64
                },
            );
        }
        config_blob(&cfg)
    }

    fn rule_patch_hook_benchmark_config_blob(
        rule_count: usize,
        first_target: &str,
        first_digest: u64,
    ) -> Vec<u8> {
        assert!((1..=MAX_RULES).contains(&rule_count));
        let mut cfg = boxed_config_zeroed();
        cfg.n_rules = rule_count as u32;
        for index in 0..rule_count {
            let target = if index == 0 {
                first_target.to_string()
            } else {
                format!("/tmp/__actplane_hook_never_{index:03}")
            };
            cfg.rules[index] = patch_rule(
                OP_OPEN,
                &target,
                0,
                1200 + index as u32,
                index as u32 + 1,
                index as u16,
                if index == 0 {
                    first_digest
                } else {
                    0xc000 + index as u64
                },
            );
        }
        config_blob(&cfg)
    }

    fn rule_bytes(rules: &[CRule]) -> &[u8] {
        unsafe {
            std::slice::from_raw_parts(rules.as_ptr().cast::<u8>(), std::mem::size_of_val(rules))
        }
    }

    fn percentile_ms(samples: &[std::time::Duration], percentile: usize) -> f64 {
        let mut nanos: Vec<u128> = samples.iter().map(|sample| sample.as_nanos()).collect();
        nanos.sort_unstable();
        let index = ((nanos.len() - 1) * percentile).div_ceil(100);
        nanos[index] as f64 / 1_000_000.0
    }

    fn percentile_ns(samples: &[std::time::Duration], percentile: usize) -> u128 {
        let mut nanos: Vec<u128> = samples.iter().map(|sample| sample.as_nanos()).collect();
        nanos.sort_unstable();
        let index = ((nanos.len() - 1) * percentile).div_ceil(100);
        nanos[index]
    }

    fn block_open_unlink_config_blob(
        open_path: &str,
        open_rule_id: u32,
        unlink_path: &str,
        unlink_rule_id: u32,
    ) -> Vec<u8> {
        assert!(open_path.len() < PAT, "test open path too long for CRule");
        assert!(
            unlink_path.len() < PAT,
            "test unlink path too long for CRule"
        );
        let mut cfg = boxed_config_zeroed();
        cfg.n_rules = 2;
        cfg.rules[0].op = OP_OPEN;
        cfg.rules[0].m = 0; // TAINT_MATCH_EXACT
        cfg.rules[0].effect = EFFECT_BLOCK;
        cfg.rules[0].rule_id = open_rule_id;
        set_cstr(&mut cfg.rules[0].target, open_path);
        cfg.rules[1].op = OP_UNLINK;
        cfg.rules[1].m = 0; // TAINT_MATCH_EXACT
        cfg.rules[1].effect = EFFECT_BLOCK;
        cfg.rules[1].rule_id = unlink_rule_id;
        set_cstr(&mut cfg.rules[1].target, unlink_path);
        config_blob(&cfg)
    }

    fn block_outside_workspace_config_blob(workspace_prefix: &str) -> Vec<u8> {
        assert!(workspace_prefix.ends_with('/'));
        assert!(workspace_prefix.len() < PAT);
        let mut cfg = boxed_config_zeroed();
        cfg.n_rules = 3;
        for (index, op) in [OP_OPEN, OP_WRITE, OP_UNLINK].into_iter().enumerate() {
            cfg.rules[index].op = op;
            cfg.rules[index].m = M_PREFIX;
            cfg.rules[index].cond_kind = C_TARGET;
            cfg.rules[index].cond_match = M_PREFIX;
            cfg.rules[index].effect = EFFECT_BLOCK;
            cfg.rules[index].rule_id = 401 + index as u32;
            set_cstr(&mut cfg.rules[index].target, "/");
            set_cstr(&mut cfg.rules[index].cond_pat[0], workspace_prefix);
        }
        config_blob(&cfg)
    }

    fn block_connect_config_blob(ipv4: u32, rule_id: u32) -> Vec<u8> {
        let mut cfg = boxed_config_zeroed();
        cfg.n_rules = 1;
        cfg.rules[0].op = OP_CONNECT;
        cfg.rules[0].m = 3; // TAINT_MATCH_ANY; address uses ipv4/mask
        cfg.rules[0].effect = EFFECT_BLOCK;
        cfg.rules[0].rule_id = rule_id;
        cfg.rules[0].ipv4 = ipv4;
        cfg.rules[0].ipv4_mask = u32::MAX;
        config_blob(&cfg)
    }

    fn exec_arg_rule_config_blob(name: &str, arg: &str, effect: u8) -> Vec<u8> {
        let mut cfg = boxed_config_zeroed();
        cfg.n_rules = 1;
        cfg.rules[0].op = OP_EXEC;
        cfg.rules[0].m = 0; // TAINT_MATCH_EXACT
        cfg.rules[0].effect = effect;
        cfg.rules[0].rule_id = 0;
        set_cstr(&mut cfg.rules[0].target, name);
        set_cstr(&mut cfg.rules[0].arg, arg);
        config_blob(&cfg)
    }

    fn source_open_any_config_blob(label: u64) -> Vec<u8> {
        let mut cfg = boxed_config_zeroed();
        cfg.n_updates = 1;
        cfg.updates[0].op = OP_OPEN;
        cfg.updates[0].m = 3; // TAINT_MATCH_ANY
        cfg.updates[0].add = label;
        config_blob(&cfg)
    }

    fn source_open_exact_config_blob(label: u64, path: &str) -> Vec<u8> {
        assert!(path.len() < PAT, "test source path too long for CUpdate");
        let mut cfg = boxed_config_zeroed();
        cfg.n_updates = 1;
        cfg.updates[0].op = OP_OPEN;
        cfg.updates[0].m = 0; // TAINT_MATCH_EXACT
        cfg.updates[0].add = label;
        set_cstr(&mut cfg.updates[0].target, path);
        config_blob(&cfg)
    }

    fn source_open_then_notify_exec_config_blob(path: &str, name: &str, label: u64) -> Vec<u8> {
        assert!(path.len() < PAT, "test source path too long for CUpdate");
        let mut cfg = boxed_config_zeroed();
        cfg.n_updates = 1;
        cfg.updates[0].op = OP_OPEN;
        cfg.updates[0].m = 0; // TAINT_MATCH_EXACT
        cfg.updates[0].add = label;
        set_cstr(&mut cfg.updates[0].target, path);
        cfg.n_rules = 1;
        cfg.rules[0].op = OP_EXEC;
        cfg.rules[0].m = 0; // TAINT_MATCH_EXACT
        cfg.rules[0].effect = EFFECT_NOTIFY;
        cfg.rules[0].rule_id = 0;
        cfg.rules[0].req = label;
        set_cstr(&mut cfg.rules[0].target, name);
        config_blob(&cfg)
    }

    fn source_open_then_notify_open_config_blob(source: &str, sink: &str, label: u64) -> Vec<u8> {
        assert!(source.len() < PAT, "test source path too long for CUpdate");
        assert!(sink.len() < PAT, "test sink path too long for CRule");
        let mut cfg = boxed_config_zeroed();
        cfg.n_updates = 1;
        cfg.updates[0].op = OP_OPEN;
        cfg.updates[0].m = 0; // TAINT_MATCH_EXACT
        cfg.updates[0].add = label;
        set_cstr(&mut cfg.updates[0].target, source);
        cfg.n_rules = 1;
        cfg.rules[0].op = OP_OPEN;
        cfg.rules[0].m = 0; // TAINT_MATCH_EXACT
        cfg.rules[0].effect = EFFECT_NOTIFY;
        cfg.rules[0].rule_id = 0;
        cfg.rules[0].req = label;
        set_cstr(&mut cfg.rules[0].target, sink);
        config_blob(&cfg)
    }

    fn declassify_exec_config_blob(name: &str, label: u64) -> Vec<u8> {
        let mut cfg = boxed_config_zeroed();
        cfg.n_updates = 1;
        cfg.updates[0].op = OP_EXEC;
        cfg.updates[0].m = 0; // TAINT_MATCH_EXACT
        cfg.updates[0].del = label;
        set_cstr(&mut cfg.updates[0].target, name);
        config_blob(&cfg)
    }

    fn source_recv_then_notify_exec_config_blob(ipv4: u32, name: &str, label: u64) -> Vec<u8> {
        let mut cfg = boxed_config_zeroed();
        cfg.n_updates = 1;
        cfg.updates[0].op = OP_RECV;
        cfg.updates[0].m = 3; // TAINT_MATCH_ANY
        cfg.updates[0].add = label;
        cfg.updates[0].ipv4 = ipv4;
        cfg.updates[0].ipv4_mask = u32::MAX;
        cfg.n_rules = 1;
        cfg.rules[0].op = OP_EXEC;
        cfg.rules[0].m = 0; // TAINT_MATCH_EXACT
        cfg.rules[0].effect = EFFECT_NOTIFY;
        cfg.rules[0].rule_id = 0;
        cfg.rules[0].req = label;
        set_cstr(&mut cfg.rules[0].target, name);
        config_blob(&cfg)
    }

    fn block_recv_endpoint_config_blob(ipv4: u32, label: u64) -> Vec<u8> {
        let mut cfg = boxed_config_zeroed();
        cfg.n_rules = 1;
        cfg.rules[0].op = OP_RECV;
        cfg.rules[0].m = 3; // TAINT_MATCH_ANY
        cfg.rules[0].effect = EFFECT_BLOCK;
        cfg.rules[0].rule_id = 0;
        cfg.rules[0].req = label;
        cfg.rules[0].ipv4 = ipv4;
        cfg.rules[0].ipv4_mask = u32::MAX;
        config_blob(&cfg)
    }

    fn notify_exec_if_label_config_blob(name: &str, label: u64) -> Vec<u8> {
        let mut cfg = boxed_config_zeroed();
        cfg.n_rules = 1;
        cfg.rules[0].op = OP_EXEC;
        cfg.rules[0].m = 0; // TAINT_MATCH_EXACT
        cfg.rules[0].effect = EFFECT_NOTIFY;
        cfg.rules[0].rule_id = 0;
        cfg.rules[0].req = label;
        set_cstr(&mut cfg.rules[0].target, name);
        config_blob(&cfg)
    }

    fn spawn_stopped_exec(path: &std::path::Path) -> std::process::Child {
        std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("kill -STOP $$; exec \"$@\"")
            .arg("actplane-domain-test")
            .arg(path)
            .spawn()
            .expect("spawn stopped executable")
    }

    fn spawn_stopped_shell(script: &str) -> std::process::Child {
        std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("kill -STOP $$; {script}"))
            .spawn()
            .expect("spawn stopped shell")
    }

    fn wait_until_stopped(child: &std::process::Child) {
        let pid = child.id() as i32;
        let stat_path = format!("/proc/{pid}/stat");
        for _ in 0..200 {
            if let Ok(stat) = std::fs::read_to_string(&stat_path) {
                if let Some((_, rest)) = stat.rsplit_once(") ") {
                    match rest.chars().next() {
                        Some('T') | Some('t') => return,
                        Some('Z') => panic!("child {pid} exited before reaching stopped state"),
                        _ => {}
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("child {pid} did not reach stopped state before resume");
    }

    fn resume_and_wait(child: &mut std::process::Child) {
        let pid = child.id() as i32;
        wait_until_stopped(child);
        let rc = unsafe { libc::kill(pid, libc::SIGCONT) };
        assert_eq!(rc, 0, "resume child {pid}");
        let status = child.wait().expect("wait child");
        assert!(status.success(), "child status {status:?}");
    }

    fn wait_child_timeout(
        child: &mut std::process::Child,
        timeout: std::time::Duration,
    ) -> Option<std::process::ExitStatus> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Some(status),
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        return None;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => panic!("try_wait child: {e}"),
            }
        }
    }

    fn mmap_shared_writer_script(src: &str, out: &str) -> String {
        format!(
            r#"import mmap, os, signal
os.kill(os.getpid(), signal.SIGSTOP)
out_fd = os.open({out:?}, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600)
try:
    os.ftruncate(out_fd, 4096)
    with open({src:?}, "rb") as src:
        src.read()
    mm = mmap.mmap(out_fd, 4096, access=mmap.ACCESS_WRITE)
    try:
        mm[:6] = b"copied"
        mm.flush()
    finally:
        mm.close()
finally:
    os.close(out_fd)
"#
        )
    }

    fn mprotect_shared_writer_script(src: &str, out: &str) -> String {
        format!(
            r#"import ctypes, os, signal
os.kill(os.getpid(), signal.SIGSTOP)
libc = ctypes.CDLL(None, use_errno=True)
PROT_READ = 1
PROT_WRITE = 2
MAP_SHARED = 1
MS_SYNC = 4
size = 4096
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
libc.msync.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
out_fd = os.open({out:?}, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600)
try:
    os.ftruncate(out_fd, size)
    addr = libc.mmap(None, size, PROT_READ, MAP_SHARED, out_fd, 0)
    if addr is None or addr == ctypes.c_void_p(-1).value:
        raise OSError(ctypes.get_errno(), "mmap failed")
    try:
        with open({src:?}, "rb") as src:
            src.read()
        if libc.mprotect(ctypes.c_void_p(addr), size, PROT_READ | PROT_WRITE) != 0:
            raise OSError(ctypes.get_errno(), "mprotect failed")
        ctypes.memmove(ctypes.c_void_p(addr), b"copied\n", 7)
        if libc.msync(ctypes.c_void_p(addr), size, MS_SYNC) != 0:
            raise OSError(ctypes.get_errno(), "msync failed")
    finally:
        libc.munmap(ctypes.c_void_p(addr), size)
finally:
    os.close(out_fd)
"#
        )
    }

    fn mremap_shared_writer_script(src: &str, out: &str) -> String {
        format!(
            r#"import ctypes, os, signal
os.kill(os.getpid(), signal.SIGSTOP)
libc = ctypes.CDLL(None, use_errno=True)
PROT_READ = 1
PROT_WRITE = 2
MAP_SHARED = 1
MS_SYNC = 4
size = 4096
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.mremap.restype = ctypes.c_void_p
libc.mremap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.c_int]
libc.msync.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
out_fd = os.open({out:?}, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600)
try:
    os.ftruncate(out_fd, size)
    addr = libc.mmap(None, size, PROT_READ | PROT_WRITE, MAP_SHARED, out_fd, 0)
    if addr is None or addr == ctypes.c_void_p(-1).value:
        raise OSError(ctypes.get_errno(), "mmap failed")
    mapped = addr
    try:
        with open({src:?}, "rb") as src:
            src.read()
        remapped = libc.mremap(ctypes.c_void_p(addr), size, size, 0)
        if remapped is None or remapped == ctypes.c_void_p(-1).value:
            raise OSError(ctypes.get_errno(), "mremap failed")
        mapped = remapped
        ctypes.memmove(ctypes.c_void_p(mapped), b"copied\n", 7)
        if libc.msync(ctypes.c_void_p(mapped), size, MS_SYNC) != 0:
            raise OSError(ctypes.get_errno(), "msync failed")
    finally:
        libc.munmap(ctypes.c_void_p(mapped), size)
finally:
    os.close(out_fd)
"#
        )
    }

    fn mprotect_read_upgrade_exec_script(src: &str, hit: &str) -> String {
        format!(
            r#"import ctypes, os, signal
libc = ctypes.CDLL(None, use_errno=True)
PROT_NONE = 0
PROT_READ = 1
MAP_PRIVATE = 2
size = 4096
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
fd = os.open({src:?}, os.O_RDONLY)
os.kill(os.getpid(), signal.SIGSTOP)
try:
    addr = libc.mmap(None, size, PROT_NONE, MAP_PRIVATE, fd, 0)
    if addr is None or addr == ctypes.c_void_p(-1).value:
        raise OSError(ctypes.get_errno(), "mmap failed")
    try:
        if libc.mprotect(ctypes.c_void_p(addr), size, PROT_READ) != 0:
            raise OSError(ctypes.get_errno(), "mprotect failed")
        data = ctypes.string_at(ctypes.c_void_p(addr), 1)
        if data != b"s":
            raise RuntimeError("unexpected mapped data")
    finally:
        libc.munmap(ctypes.c_void_p(addr), size)
finally:
    os.close(fd)
os.execv({hit:?}, [{hit:?}])
"#
        )
    }

    fn mprotect_two_mapping_read_upgrade_exec_script(
        src_a: &str,
        src_b: &str,
        hit: &str,
    ) -> String {
        format!(
            r#"import ctypes, os, signal
libc = ctypes.CDLL(None, use_errno=True)
PROT_NONE = 0
PROT_READ = 1
MAP_PRIVATE = 2
size = 4096
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
fd_a = os.open({src_a:?}, os.O_RDONLY)
fd_b = os.open({src_b:?}, os.O_RDONLY)
os.kill(os.getpid(), signal.SIGSTOP)
addr_a = libc.mmap(None, size, PROT_NONE, MAP_PRIVATE, fd_a, 0)
addr_b = libc.mmap(None, size, PROT_NONE, MAP_PRIVATE, fd_b, 0)
if addr_a is None or addr_a == ctypes.c_void_p(-1).value:
    raise OSError(ctypes.get_errno(), "mmap src_a failed")
if addr_b is None or addr_b == ctypes.c_void_p(-1).value:
    raise OSError(ctypes.get_errno(), "mmap src_b failed")
try:
    if libc.mprotect(ctypes.c_void_p(addr_a), size, PROT_READ) != 0:
        raise OSError(ctypes.get_errno(), "mprotect src_a failed")
    data = ctypes.string_at(ctypes.c_void_p(addr_a), 1)
    if data != b"s":
        raise RuntimeError("unexpected mapped data")
finally:
    libc.munmap(ctypes.c_void_p(addr_b), size)
    libc.munmap(ctypes.c_void_p(addr_a), size)
    os.close(fd_b)
    os.close(fd_a)
os.execv({hit:?}, [{hit:?}])
"#
        )
    }

    struct LiveBpfTestGuard {
        _lock: std::sync::MutexGuard<'static, ()>,
        old_hook_profile: Option<std::ffi::OsString>,
        old_enable_advanced_hooks: Option<std::ffi::OsString>,
        old_advanced_tracepoints: Option<std::ffi::OsString>,
    }

    impl Drop for LiveBpfTestGuard {
        fn drop(&mut self) {
            if let Some(v) = self.old_hook_profile.take() {
                std::env::set_var("ACTPLANE_HOOK_PROFILE", v);
            } else {
                std::env::remove_var("ACTPLANE_HOOK_PROFILE");
            }
            restore_env(
                "ACTPLANE_ENABLE_ADVANCED_HOOKS",
                self.old_enable_advanced_hooks.take(),
            );
            restore_env(
                "ACTPLANE_ADVANCED_TRACEPOINTS",
                self.old_advanced_tracepoints.take(),
            );
        }
    }

    struct PinnedRootTestGuard {
        path: std::path::PathBuf,
        old_pin_root: Option<std::ffi::OsString>,
    }

    impl PinnedRootTestGuard {
        fn install(path: std::path::PathBuf) -> Self {
            if path.exists() {
                std::fs::remove_dir_all(&path).expect("remove stale pinned test root");
            }
            let old_pin_root = std::env::var_os(PIN_ROOT_ENV);
            std::env::set_var(PIN_ROOT_ENV, &path);
            Self { path, old_pin_root }
        }

        fn cleanup(&self) -> io::Result<()> {
            if self.path.exists() {
                std::fs::remove_dir_all(&self.path)?;
            }
            Ok(())
        }
    }

    impl Drop for PinnedRootTestGuard {
        fn drop(&mut self) {
            let _ = self.cleanup();
            restore_env(PIN_ROOT_ENV, self.old_pin_root.take());
        }
    }

    fn live_bpf_test_guard() -> LiveBpfTestGuard {
        live_bpf_test_guard_for_profile("full")
    }

    fn restore_env(name: &str, value: Option<std::ffi::OsString>) {
        if let Some(value) = value {
            std::env::set_var(name, value);
        } else {
            std::env::remove_var(name);
        }
    }

    fn live_bpf_test_guard_for_profile(profile: &str) -> LiveBpfTestGuard {
        static LIVE_BPF_TEST_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> =
            std::sync::OnceLock::new();
        let lock = LIVE_BPF_TEST_LOCK
            .get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let old_hook_profile = std::env::var_os("ACTPLANE_HOOK_PROFILE");
        let old_enable_advanced_hooks = std::env::var_os("ACTPLANE_ENABLE_ADVANCED_HOOKS");
        let old_advanced_tracepoints = std::env::var_os("ACTPLANE_ADVANCED_TRACEPOINTS");
        std::env::set_var("ACTPLANE_HOOK_PROFILE", profile);
        if profile != "full" {
            std::env::remove_var("ACTPLANE_ENABLE_ADVANCED_HOOKS");
            std::env::remove_var("ACTPLANE_ADVANCED_TRACEPOINTS");
        }
        LiveBpfTestGuard {
            _lock: lock,
            old_hook_profile,
            old_enable_advanced_hooks,
            old_advanced_tracepoints,
        }
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF programs"]
    fn unseeded_processes_do_not_match_global_policy() {
        let policy = notify_exec_config_blob("apoutside");
        let mut loader = Loader::load(&policy).expect("load eBPF engine");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        let tmp =
            std::env::temp_dir().join(format!("actplane-unseeded-smoke-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let hit_path = tmp.join("apoutside");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");
        let status = std::process::Command::new(&hit_path)
            .status()
            .expect("run matching executable");
        assert!(status.success());

        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(250))
                .is_err(),
            "unseeded process matched a global rule"
        );

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF programs"]
    fn exec_argv_notify_matches_token_smoke() {
        let policy = exec_arg_rule_config_blob("apargnotify", "needle", EFFECT_NOTIFY);
        let mut loader = Loader::load(&policy).expect("load eBPF engine");
        let caller_pid = loader
            .reload_handle()
            .expect("PID alias handle")
            .register_current_pid_alias(std::process::id() as i32)
            .expect("BPF-visible caller pid");
        loader
            .seed_label(caller_pid, 1)
            .expect("seed current test domain");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        let tmp = std::env::temp_dir().join(format!("actplane-argv-notify-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let hit_path = tmp.join("apargnotify");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let miss = std::process::Command::new(&hit_path)
            .arg("other")
            .status()
            .expect("run non-matching argv executable");
        assert!(miss.success());
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(250))
                .is_err(),
            "non-matching argv token reported a violation"
        );

        let hit = std::process::Command::new(&hit_path)
            .arg("needle")
            .status()
            .expect("run matching argv executable");
        assert!(hit.success());
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("argv-sensitive notify violation");
        assert_eq!(v.effect, EFFECT_NOTIFY as u32);
        assert!(!v.blocked, "notify should not block: {v:?}");
        assert!(!v.killed, "notify should not kill: {v:?}");
        assert!(v.target.ends_with("apargnotify"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF programs"]
    fn exec_argv_kill_terminates_post_exec_smoke() {
        let policy = exec_arg_rule_config_blob("apargkill", "needle", EFFECT_KILL);
        let mut loader = Loader::load(&policy).expect("load eBPF engine");
        let caller_pid = loader
            .reload_handle()
            .expect("PID alias handle")
            .register_current_pid_alias(std::process::id() as i32)
            .expect("BPF-visible caller pid");
        loader
            .seed_label(caller_pid, 1)
            .expect("seed current test domain");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        let tmp = std::env::temp_dir().join(format!("actplane-argv-kill-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let hit_path = tmp.join("apargkill");
        std::fs::copy("/bin/sh", &hit_path).expect("copy /bin/sh");

        let mut child = std::process::Command::new(&hit_path)
            .arg("-c")
            .arg("sleep 30")
            .arg("needle")
            .spawn()
            .expect("spawn matching argv executable");
        let status = match wait_child_timeout(&mut child, std::time::Duration::from_secs(2)) {
            Some(status) => status,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("argv-sensitive kill rule did not terminate child");
            }
        };
        assert!(!status.success(), "kill rule child status {status:?}");

        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("argv-sensitive kill violation");
        assert_eq!(v.effect, EFFECT_KILL as u32);
        assert!(v.killed, "kill violation did not set killed=true: {v:?}");
        assert!(
            !v.blocked,
            "argv-sensitive kill should come from post-exec tracepoint: {v:?}"
        );
        assert!(v.target.ends_with("apargkill"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF, active BPF LSM, and loads live eBPF programs"]
    fn lsm_static_write_and_unlink_hooks_are_distinct_smoke() {
        if !bpf_lsm_active() {
            eprintln!("skipping LSM path write hook smoke: bpf LSM is not active");
            return;
        }
        let _guard = live_bpf_test_guard_for_profile("minimal");
        let label = 1;
        let tmp = std::env::temp_dir().join(format!(
            "actplane-lsm-path-write-smoke-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let unlink_path = tmp.join("protected-unlink");
        let truncate_path = tmp.join("protected-truncate");
        std::fs::write(&unlink_path, "keep unlink\n").expect("write unlink file");
        std::fs::write(&truncate_path, "keep truncate\n").expect("write truncate file");

        let mut cfg = boxed_config_zeroed();
        cfg.n_rules = 2;
        cfg.rules[0].op = OP_UNLINK;
        cfg.rules[0].m = M_EXACT;
        cfg.rules[0].effect = EFFECT_BLOCK;
        cfg.rules[0].rule_id = 701;
        cfg.rules[0].req = label;
        set_cstr(
            &mut cfg.rules[0].target,
            unlink_path.to_string_lossy().as_ref(),
        );
        cfg.rules[1].op = OP_WRITE;
        cfg.rules[1].m = M_EXACT;
        cfg.rules[1].effect = EFFECT_BLOCK;
        cfg.rules[1].rule_id = 702;
        cfg.rules[1].req = label;
        set_cstr(
            &mut cfg.rules[1].target,
            truncate_path.to_string_lossy().as_ref(),
        );
        let policy = config_blob(&cfg);
        let mut loader = Loader::load(&policy).expect("load eBPF engine");
        let caller_pid = loader
            .reload_handle()
            .expect("static policy handle")
            .register_current_pid_alias(std::process::id() as i32)
            .expect("BPF-visible caller pid");
        assert!(
            loader.enforce_mode(),
            "BPF LSM should be active for this test"
        );
        loader
            .seed_label(caller_pid, label)
            .expect("seed current test domain");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        let unlink_err = std::fs::remove_file(&unlink_path).expect_err("unlink should be blocked");
        assert_eq!(unlink_err.raw_os_error(), Some(libc::EPERM));
        assert!(unlink_path.is_file(), "blocked unlink removed the file");

        let write_error = std::fs::OpenOptions::new()
            .append(true)
            .open(&truncate_path)
            .expect_err("opening the protected target for writing should fail");
        assert_eq!(write_error.raw_os_error(), Some(libc::EPERM));
        let truncate_contents =
            std::fs::read_to_string(&truncate_path).expect("read truncate file");
        assert_eq!(truncate_contents, "keep truncate\n");

        let mut seen_ops = Vec::new();
        for _ in 0..2 {
            let v = rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("blocked mutation violation event");
            assert!(v.blocked, "violation was not marked blocked: {v:?}");
            seen_ops.push(v.op);
        }
        assert!(
            seen_ops.contains(&(OP_UNLINK as u32)),
            "missing unlink event"
        );
        assert!(seen_ops.contains(&(OP_WRITE as u32)), "missing write event");

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF, active BPF LSM, and loads live eBPF programs"]
    fn lsm_fd_write_after_late_read_propagates_file_label_smoke() {
        if !bpf_lsm_active() {
            eprintln!("skipping LSM fd write flow smoke: bpf LSM is not active");
            return;
        }
        let _guard = live_bpf_test_guard();
        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp = std::env::temp_dir().join(format!("actplane-lsm-fd-flow-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let out_path = tmp.join("out");
        let hit_path = tmp.join("apfdhit");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let out = out_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let policy = source_open_then_notify_exec_config_blob(&src, "apfdhit", label);
        let mut loader = Loader::load(&policy).expect("load eBPF engine");
        assert!(
            loader.enforce_mode(),
            "BPF LSM should be active for this test"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let mut writer =
            spawn_stopped_shell(&format!("exec 3> {out}; read _ < {src}; echo copied >&3"));
        let mut reader = spawn_stopped_shell(&format!("read _ < {out}; exec {hit}"));

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        resume_and_wait(&mut writer);
        assert!(
            out_path.is_file(),
            "writer did not create the output file before reader ran"
        );
        while rx.try_recv().is_ok() {}

        resume_and_wait(&mut reader);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("reader should inherit label written through an already-open fd");
        assert!(v.target.ends_with("apfdhit"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF programs"]
    fn object_label_open_violation_reports_file_provenance_smoke() {
        let _guard = live_bpf_test_guard();
        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp =
            std::env::temp_dir().join(format!("actplane-object-prov-smoke-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let shared_path = tmp.join("shared");
        std::fs::write(&src_path, "secret\n").expect("write source");

        let src = src_path.to_string_lossy().to_string();
        let shared = shared_path.to_string_lossy().to_string();
        let policy = source_open_then_notify_open_config_blob(&src, &shared, label);
        let mut loader = Loader::load(&policy).expect("load eBPF engine");
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let mut writer =
            spawn_stopped_shell(&format!("read _ < {src}; printf 'copied\\n' > {shared}"));
        let mut reader = spawn_stopped_shell(&format!("read _ < {shared}"));

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        resume_and_wait(&mut writer);
        assert!(
            shared_path.is_file(),
            "writer did not create the shared file before reader ran"
        );
        while rx.try_recv().is_ok() {}

        resume_and_wait(&mut reader);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("open sink should report the file object's provenance");
        assert_eq!(v.op, OP_OPEN as u32);
        assert_eq!(v.matched_label, label);
        assert_eq!(v.matched_labels, label);
        assert!(
            v.target.ends_with("/shared") || v.target == shared,
            "target was {}",
            v.target
        );
        let provenance = v.provenance.expect("file object provenance");
        assert_eq!(provenance.label, label);
        assert_eq!(provenance.op, OP_OPEN as u32);
        assert!(
            provenance.target.ends_with("/src") || provenance.target == src,
            "provenance target was {}",
            provenance.target
        );

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF, active BPF LSM, and loads live eBPF programs"]
    fn lsm_mmap_shared_write_after_late_read_propagates_file_label_smoke() {
        if !bpf_lsm_active() {
            eprintln!("skipping LSM mmap write flow smoke: bpf LSM is not active");
            return;
        }
        let _guard = live_bpf_test_guard();
        if std::process::Command::new("python3")
            .arg("-c")
            .arg("import mmap")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("skipping LSM mmap write flow smoke: python3 mmap is not available");
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp = std::env::temp_dir().join(format!("actplane-lsm-mmap-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let out_path = tmp.join("out");
        let hit_path = tmp.join("apmaphit");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let out = out_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let policy = source_open_then_notify_exec_config_blob(&src, "apmaphit", label);
        let mut loader = Loader::load(&policy).expect("load eBPF engine");
        assert!(
            loader.enforce_mode(),
            "BPF LSM should be active for this test"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let mut writer = std::process::Command::new("python3")
            .arg("-c")
            .arg(mmap_shared_writer_script(&src, &out))
            .spawn()
            .expect("spawn stopped mmap writer");
        let mut reader = spawn_stopped_shell(&format!("read _ < {out}; exec {hit}"));

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        resume_and_wait(&mut writer);
        assert!(
            out_path.is_file(),
            "writer did not create the output file before reader ran"
        );
        while rx.try_recv().is_ok() {}

        resume_and_wait(&mut reader);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("LSM reader should inherit label written through shared mmap");
        assert!(v.target.ends_with("apmaphit"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF, active BPF LSM, and loads live eBPF programs"]
    fn lsm_mprotect_shared_write_after_late_read_propagates_file_label_smoke() {
        if !bpf_lsm_active() {
            eprintln!("skipping LSM mprotect write flow smoke: bpf LSM is not active");
            return;
        }
        let _guard = live_bpf_test_guard();
        if std::process::Command::new("python3")
            .arg("-c")
            .arg("import ctypes")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("skipping LSM mprotect write flow smoke: python3 ctypes is not available");
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp =
            std::env::temp_dir().join(format!("actplane-lsm-mprotect-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let out_path = tmp.join("out");
        let hit_path = tmp.join("apmprothit");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let out = out_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let policy = source_open_then_notify_exec_config_blob(&src, "apmprothit", label);
        let mut loader = Loader::load(&policy).expect("load eBPF engine");
        assert!(
            loader.enforce_mode(),
            "BPF LSM should be active for this test"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let mut writer = std::process::Command::new("python3")
            .arg("-c")
            .arg(mprotect_shared_writer_script(&src, &out))
            .spawn()
            .expect("spawn stopped mprotect writer");
        let mut reader = spawn_stopped_shell(&format!("read _ < {out}; exec {hit}"));

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        resume_and_wait(&mut writer);
        assert!(
            out_path.is_file(),
            "writer did not create the output file before reader ran"
        );
        while rx.try_recv().is_ok() {}

        resume_and_wait(&mut reader);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("LSM reader should inherit label written after mprotect");
        assert!(v.target.ends_with("apmprothit"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF, active BPF LSM, and loads live eBPF programs"]
    fn lsm_mprotect_read_upgrade_source_taints_subject_smoke() {
        if !bpf_lsm_active() {
            eprintln!("skipping LSM mprotect read-upgrade smoke: bpf LSM is not active");
            return;
        }
        let _guard = live_bpf_test_guard();
        if std::process::Command::new("python3")
            .arg("-c")
            .arg("import ctypes")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("skipping LSM mprotect read-upgrade smoke: python3 ctypes is not available");
            return;
        }

        let label = 1;
        let tmp =
            std::env::temp_dir().join(format!("actplane-lsm-mprotect-read-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let hit_path = tmp.join("apmprdhit");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let mut subject = std::process::Command::new("python3")
            .arg("-c")
            .arg(mprotect_read_upgrade_exec_script(&src, &hit))
            .spawn()
            .expect("spawn stopped mprotect read-upgrade subject");
        wait_until_stopped(&subject);

        let policy = source_open_then_notify_exec_config_blob("src", "apmprdhit", label);
        let mut loader = Loader::load(&policy).expect("load eBPF engine");
        assert!(
            loader.enforce_mode(),
            "BPF LSM should be active for this test"
        );
        let subject_pid = subject.id() as i32;
        loader
            .bind_state(
                subject_pid,
                subject_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind stopped subject domain");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        resume_and_wait(&mut subject);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("LSM subject should inherit source label on mprotect read upgrade");
        assert!(v.target.ends_with("apmprdhit"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF tracepoints"]
    fn tracepoint_fd_write_after_late_read_propagates_file_label_smoke() {
        let _guard = live_bpf_test_guard();
        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp = std::env::temp_dir().join(format!("actplane-tp-fd-flow-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let out_path = tmp.join("out");
        let hit_path = tmp.join("aptpfdhit");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let out = out_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let policy = source_open_then_notify_exec_config_blob(&src, "aptpfdhit", label);
        let old_force = std::env::var_os("ACTPLANE_FORCE_TRACEPOINT");
        std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", "1");
        let loaded = Loader::load(&policy);
        if let Some(v) = old_force {
            std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", v);
        } else {
            std::env::remove_var("ACTPLANE_FORCE_TRACEPOINT");
        }
        let mut loader = loaded.expect("load tracepoint eBPF engine");
        assert!(
            !loader.enforce_mode(),
            "forced tracepoint mode should not attach BPF LSM"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let mut writer =
            spawn_stopped_shell(&format!("exec 3> {out}; read _ < {src}; echo copied >&3"));
        let mut reader = spawn_stopped_shell(&format!("read _ < {out}; exec {hit}"));

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        resume_and_wait(&mut writer);
        assert!(
            out_path.is_file(),
            "writer did not create the output file before reader ran"
        );
        while rx.try_recv().is_ok() {}

        resume_and_wait(&mut reader);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("tracepoint reader should inherit label written through an already-open fd");
        assert!(v.target.ends_with("aptpfdhit"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF tracepoints"]
    fn tracepoint_mmap_shared_write_after_late_read_propagates_file_label_smoke() {
        let _guard = live_bpf_test_guard();
        if std::process::Command::new("python3")
            .arg("-c")
            .arg("import mmap")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("skipping tracepoint mmap write flow smoke: python3 mmap is not available");
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp = std::env::temp_dir().join(format!("actplane-tp-mmap-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let out_path = tmp.join("out");
        let hit_path = tmp.join("aptpmaphit");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let out = out_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let policy = source_open_then_notify_exec_config_blob(&src, "aptpmaphit", label);
        let old_force = std::env::var_os("ACTPLANE_FORCE_TRACEPOINT");
        std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", "1");
        let loaded = Loader::load(&policy);
        if let Some(v) = old_force {
            std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", v);
        } else {
            std::env::remove_var("ACTPLANE_FORCE_TRACEPOINT");
        }
        let mut loader = loaded.expect("load tracepoint eBPF engine");
        assert!(
            !loader.enforce_mode(),
            "forced tracepoint mode should not attach BPF LSM"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let mut writer = std::process::Command::new("python3")
            .arg("-c")
            .arg(mmap_shared_writer_script(&src, &out))
            .spawn()
            .expect("spawn stopped mmap writer");
        let mut reader = spawn_stopped_shell(&format!("read _ < {out}; exec {hit}"));

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        resume_and_wait(&mut writer);
        assert!(
            out_path.is_file(),
            "writer did not create the output file before reader ran"
        );
        while rx.try_recv().is_ok() {}

        resume_and_wait(&mut reader);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("tracepoint reader should inherit label written through shared mmap");
        assert!(v.target.ends_with("aptpmaphit"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF tracepoints"]
    fn tracepoint_mprotect_shared_write_after_late_read_propagates_file_label_smoke() {
        let _guard = live_bpf_test_guard();
        if std::process::Command::new("python3")
            .arg("-c")
            .arg("import ctypes")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_err()
        {
            eprintln!(
                "skipping tracepoint mprotect write flow smoke: python3 ctypes is not available"
            );
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp = std::env::temp_dir().join(format!("actplane-tp-mprotect-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let out_path = tmp.join("out");
        let hit_path = tmp.join("aptpmprothit");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let out = out_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let policy = source_open_then_notify_exec_config_blob(&src, "aptpmprothit", label);
        let old_force = std::env::var_os("ACTPLANE_FORCE_TRACEPOINT");
        std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", "1");
        let loaded = Loader::load(&policy);
        if let Some(v) = old_force {
            std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", v);
        } else {
            std::env::remove_var("ACTPLANE_FORCE_TRACEPOINT");
        }
        let mut loader = loaded.expect("load tracepoint eBPF engine");
        assert!(
            !loader.enforce_mode(),
            "forced tracepoint mode should not attach BPF LSM"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let mut writer = std::process::Command::new("python3")
            .arg("-c")
            .arg(mprotect_shared_writer_script(&src, &out))
            .spawn()
            .expect("spawn stopped mprotect writer");
        let mut reader = spawn_stopped_shell(&format!("read _ < {out}; exec {hit}"));

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        resume_and_wait(&mut writer);
        assert!(
            out_path.is_file(),
            "writer did not create the output file before reader ran"
        );
        while rx.try_recv().is_ok() {}

        resume_and_wait(&mut reader);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("tracepoint reader should inherit label written after mprotect");
        assert!(
            v.target.ends_with("aptpmprothit"),
            "target was {}",
            v.target
        );

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF tracepoints"]
    fn tracepoint_mprotect_read_upgrade_source_taints_subject_smoke() {
        let _guard = live_bpf_test_guard();
        if std::process::Command::new("python3")
            .arg("-c")
            .arg("import ctypes")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_err()
        {
            eprintln!(
                "skipping tracepoint mprotect read-upgrade smoke: python3 ctypes is not available"
            );
            return;
        }

        let label = 1;
        let tmp =
            std::env::temp_dir().join(format!("actplane-tp-mprotect-read-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let hit_path = tmp.join("aptpmprdhit");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let mut subject = std::process::Command::new("python3")
            .arg("-c")
            .arg(mprotect_read_upgrade_exec_script(&src, &hit))
            .spawn()
            .expect("spawn stopped mprotect read-upgrade subject");
        wait_until_stopped(&subject);

        let policy = source_open_then_notify_exec_config_blob("src", "aptpmprdhit", label);
        let old_force = std::env::var_os("ACTPLANE_FORCE_TRACEPOINT");
        std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", "1");
        let loaded = Loader::load(&policy);
        if let Some(v) = old_force {
            std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", v);
        } else {
            std::env::remove_var("ACTPLANE_FORCE_TRACEPOINT");
        }
        let mut loader = loaded.expect("load tracepoint eBPF engine");
        assert!(
            !loader.enforce_mode(),
            "forced tracepoint mode should not attach BPF LSM"
        );
        let subject_pid = subject.id() as i32;
        loader
            .bind_state(
                subject_pid,
                subject_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind stopped subject domain");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        resume_and_wait(&mut subject);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("tracepoint subject should inherit source label on mprotect read upgrade");
        assert!(v.target.ends_with("aptpmprdhit"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF tracepoints"]
    fn tracepoint_mmap_exact_start_tracks_multiple_mappings_smoke() {
        let _guard = live_bpf_test_guard();
        if std::process::Command::new("python3")
            .arg("-c")
            .arg("import ctypes")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_err()
        {
            eprintln!(
                "skipping tracepoint mmap multi-mapping smoke: python3 ctypes is not available"
            );
            return;
        }

        let label = 1;
        let tmp =
            std::env::temp_dir().join(format!("actplane-tp-mmap-multi-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_a_path = tmp.join("src_a");
        let src_b_path = tmp.join("src_b");
        let hit_path = tmp.join("aptpmmultihit");
        std::fs::write(&src_a_path, "secret-a\n").expect("write source a");
        std::fs::write(&src_b_path, "secret-b\n").expect("write source b");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src_a = src_a_path.to_string_lossy().to_string();
        let src_b = src_b_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let mut subject = std::process::Command::new("python3")
            .arg("-c")
            .arg(mprotect_two_mapping_read_upgrade_exec_script(
                &src_a, &src_b, &hit,
            ))
            .spawn()
            .expect("spawn stopped mmap multi-mapping subject");
        wait_until_stopped(&subject);

        let policy = source_open_then_notify_exec_config_blob("src_a", "aptpmmultihit", label);
        let old_force = std::env::var_os("ACTPLANE_FORCE_TRACEPOINT");
        std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", "1");
        let loaded = Loader::load(&policy);
        if let Some(v) = old_force {
            std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", v);
        } else {
            std::env::remove_var("ACTPLANE_FORCE_TRACEPOINT");
        }
        let mut loader = loaded.expect("load tracepoint eBPF engine");
        assert!(
            !loader.enforce_mode(),
            "forced tracepoint mode should not attach BPF LSM"
        );
        let subject_pid = subject.id() as i32;
        loader
            .bind_state(
                subject_pid,
                subject_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind stopped subject domain");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        resume_and_wait(&mut subject);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("tracepoint subject should keep the older mmap record after a later mmap");
        assert!(
            v.target.ends_with("aptpmmultihit"),
            "target was {}",
            v.target
        );

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF tracepoints"]
    fn tracepoint_mremap_shared_write_after_late_read_propagates_file_label_smoke() {
        let _guard = live_bpf_test_guard();
        if std::process::Command::new("python3")
            .arg("-c")
            .arg("import ctypes")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_err()
        {
            eprintln!(
                "skipping tracepoint mremap write flow smoke: python3 ctypes is not available"
            );
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp = std::env::temp_dir().join(format!("actplane-tp-mremap-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let out_path = tmp.join("out");
        let hit_path = tmp.join("aptpmremaphit");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let out = out_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let policy = source_open_then_notify_exec_config_blob(&src, "aptpmremaphit", label);
        let old_force = std::env::var_os("ACTPLANE_FORCE_TRACEPOINT");
        std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", "1");
        let loaded = Loader::load(&policy);
        if let Some(v) = old_force {
            std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", v);
        } else {
            std::env::remove_var("ACTPLANE_FORCE_TRACEPOINT");
        }
        let mut loader = loaded.expect("load tracepoint eBPF engine");
        assert!(
            !loader.enforce_mode(),
            "forced tracepoint mode should not attach BPF LSM"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let mut writer = std::process::Command::new("python3")
            .arg("-c")
            .arg(mremap_shared_writer_script(&src, &out))
            .spawn()
            .expect("spawn stopped mremap writer");
        let mut reader = spawn_stopped_shell(&format!("read _ < {out}; exec {hit}"));

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        resume_and_wait(&mut writer);
        assert!(
            out_path.is_file(),
            "writer did not create the output file before reader ran"
        );
        while rx.try_recv().is_ok() {}

        resume_and_wait(&mut reader);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("tracepoint reader should inherit label written after mremap");
        assert!(
            v.target.ends_with("aptpmremaphit"),
            "target was {}",
            v.target
        );

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF tracepoints"]
    fn tracepoint_fcntl_dup_fd_flow_smoke() {
        let _guard = live_bpf_test_guard();
        if std::process::Command::new("python3")
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("skipping fcntl fd-flow smoke: python3 is not available");
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp = std::env::temp_dir().join(format!("actplane-tp-fcntl-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let out_path = tmp.join("out");
        let hit_path = tmp.join("aptpfcntlhit");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let out = out_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let policy = source_open_then_notify_exec_config_blob(&src, "aptpfcntlhit", label);
        let old_force = std::env::var_os("ACTPLANE_FORCE_TRACEPOINT");
        std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", "1");
        let loaded = Loader::load(&policy);
        if let Some(v) = old_force {
            std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", v);
        } else {
            std::env::remove_var("ACTPLANE_FORCE_TRACEPOINT");
        }
        let mut loader = loaded.expect("load tracepoint eBPF engine");
        assert!(
            !loader.enforce_mode(),
            "forced tracepoint mode should not attach BPF LSM"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let py = format!(
            r#"import fcntl, os, signal
os.kill(os.getpid(), signal.SIGSTOP)
out_fd = os.open({out:?}, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with open({src:?}, "rb") as src:
    src.read()
dup_fd = fcntl.fcntl(out_fd, fcntl.F_DUPFD, 10)
os.write(dup_fd, b"copied\n")
os.close(dup_fd)
os.close(out_fd)
"#
        );
        let mut writer = std::process::Command::new("python3")
            .arg("-c")
            .arg(py)
            .spawn()
            .expect("spawn stopped fcntl writer");
        let mut reader = spawn_stopped_shell(&format!("read _ < {out}; exec {hit}"));

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        resume_and_wait(&mut writer);
        assert!(
            out_path.is_file(),
            "writer did not create the output file before reader ran"
        );
        while rx.try_recv().is_ok() {}

        resume_and_wait(&mut reader);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("tracepoint reader should inherit label written through fcntl-duplicated fd");
        assert!(
            v.target.ends_with("aptpfcntlhit"),
            "target was {}",
            v.target
        );

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF tracepoints"]
    fn tracepoint_sendfile_fd_flow_smoke() {
        let _guard = live_bpf_test_guard();
        let python_has_sendfile = std::process::Command::new("python3")
            .arg("-c")
            .arg("import os; raise SystemExit(0 if hasattr(os, 'sendfile') else 1)")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !python_has_sendfile {
            eprintln!("skipping sendfile fd-flow smoke: python3 os.sendfile is not available");
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp = std::env::temp_dir().join(format!("actplane-tp-sendfile-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let out_path = tmp.join("out");
        let hit_path = tmp.join("aptpsendfilehit");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let out = out_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let policy = source_open_then_notify_exec_config_blob(&src, "aptpsendfilehit", label);
        let old_force = std::env::var_os("ACTPLANE_FORCE_TRACEPOINT");
        std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", "1");
        let loaded = Loader::load(&policy);
        if let Some(v) = old_force {
            std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", v);
        } else {
            std::env::remove_var("ACTPLANE_FORCE_TRACEPOINT");
        }
        let mut loader = loaded.expect("load tracepoint eBPF engine");
        assert!(
            !loader.enforce_mode(),
            "forced tracepoint mode should not attach BPF LSM"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let py = format!(
            r#"import os, signal
os.kill(os.getpid(), signal.SIGSTOP)
out_fd = os.open({out:?}, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
src_fd = os.open({src:?}, os.O_RDONLY)
try:
    os.sendfile(out_fd, src_fd, 0, 4096)
finally:
    os.close(src_fd)
    os.close(out_fd)
"#
        );
        let mut writer = std::process::Command::new("python3")
            .arg("-c")
            .arg(py)
            .spawn()
            .expect("spawn stopped sendfile writer");
        let mut reader = spawn_stopped_shell(&format!("read _ < {out}; exec {hit}"));

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        resume_and_wait(&mut writer);
        assert!(
            out_path.is_file(),
            "writer did not create the output file before reader ran"
        );
        while rx.try_recv().is_ok() {}

        resume_and_wait(&mut reader);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("tracepoint reader should inherit label written through sendfile");
        assert!(
            v.target.ends_with("aptpsendfilehit"),
            "target was {}",
            v.target
        );

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF tracepoints"]
    fn tracepoint_copy_file_range_fd_flow_smoke() {
        let _guard = live_bpf_test_guard();
        let python_has_copy_file_range = std::process::Command::new("python3")
            .arg("-c")
            .arg("import os; raise SystemExit(0 if hasattr(os, 'copy_file_range') else 1)")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !python_has_copy_file_range {
            eprintln!(
                "skipping copy_file_range fd-flow smoke: python3 os.copy_file_range is not available"
            );
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp = std::env::temp_dir().join(format!(
            "actplane-tp-copy-file-range-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let out_path = tmp.join("out");
        let hit_path = tmp.join("aptpcfrhit");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let out = out_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let policy = source_open_then_notify_exec_config_blob(&src, "aptpcfrhit", label);
        let old_force = std::env::var_os("ACTPLANE_FORCE_TRACEPOINT");
        std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", "1");
        let loaded = Loader::load(&policy);
        if let Some(v) = old_force {
            std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", v);
        } else {
            std::env::remove_var("ACTPLANE_FORCE_TRACEPOINT");
        }
        let mut loader = loaded.expect("load tracepoint eBPF engine");
        assert!(
            !loader.enforce_mode(),
            "forced tracepoint mode should not attach BPF LSM"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let py = format!(
            r#"import os, signal
os.kill(os.getpid(), signal.SIGSTOP)
out_fd = os.open({out:?}, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
src_fd = os.open({src:?}, os.O_RDONLY)
try:
    os.copy_file_range(src_fd, out_fd, 4096)
finally:
    os.close(src_fd)
    os.close(out_fd)
"#
        );
        let mut writer = std::process::Command::new("python3")
            .arg("-c")
            .arg(py)
            .spawn()
            .expect("spawn stopped copy_file_range writer");
        let mut reader = spawn_stopped_shell(&format!("read _ < {out}; exec {hit}"));

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        resume_and_wait(&mut writer);
        assert!(
            out_path.is_file(),
            "writer did not create the output file before reader ran"
        );
        while rx.try_recv().is_ok() {}

        resume_and_wait(&mut reader);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("tracepoint reader should inherit label written through copy_file_range");
        assert!(v.target.ends_with("aptpcfrhit"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF tracepoints"]
    fn tracepoint_pipe_fork_fd_flow_smoke() {
        let _guard = live_bpf_test_guard();
        if std::process::Command::new("python3")
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("skipping pipe fd-flow smoke: python3 is not available");
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp = std::env::temp_dir().join(format!("actplane-tp-pipe-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let hit_path = tmp.join("aptppipehit");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let policy = source_open_then_notify_exec_config_blob(&src, "aptppipehit", label);
        let old_force = std::env::var_os("ACTPLANE_FORCE_TRACEPOINT");
        std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", "1");
        let loaded = Loader::load(&policy);
        if let Some(v) = old_force {
            std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", v);
        } else {
            std::env::remove_var("ACTPLANE_FORCE_TRACEPOINT");
        }
        let mut loader = loaded.expect("load tracepoint eBPF engine");
        assert!(
            !loader.enforce_mode(),
            "forced tracepoint mode should not attach BPF LSM"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let py = format!(
            r#"import os, signal, sys
os.kill(os.getpid(), signal.SIGSTOP)
r_fd, w_fd = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(w_fd)
    os.read(r_fd, 4096)
    os.close(r_fd)
    os.execv({hit:?}, [{hit:?}])
os.close(r_fd)
with open({src:?}, "rb") as src:
    src.read()
os.write(w_fd, b"x")
os.close(w_fd)
_, status = os.waitpid(pid, 0)
raise SystemExit(0 if status == 0 else 1)
"#
        );
        let mut actor = std::process::Command::new("python3")
            .arg("-c")
            .arg(py)
            .spawn()
            .expect("spawn stopped pipe actor");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        while rx.try_recv().is_ok() {}

        resume_and_wait(&mut actor);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("forked child should inherit label read through pipe");
        assert!(v.target.ends_with("aptppipehit"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF tracepoints"]
    fn tracepoint_socketpair_fork_fd_flow_smoke() {
        let _guard = live_bpf_test_guard();
        if std::process::Command::new("python3")
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("skipping socketpair fd-flow smoke: python3 is not available");
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp =
            std::env::temp_dir().join(format!("actplane-tp-socketpair-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let hit_path = tmp.join("aptpsockhit");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let policy = source_open_then_notify_exec_config_blob(&src, "aptpsockhit", label);
        let old_force = std::env::var_os("ACTPLANE_FORCE_TRACEPOINT");
        std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", "1");
        let loaded = Loader::load(&policy);
        if let Some(v) = old_force {
            std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", v);
        } else {
            std::env::remove_var("ACTPLANE_FORCE_TRACEPOINT");
        }
        let mut loader = loaded.expect("load tracepoint eBPF engine");
        assert!(
            !loader.enforce_mode(),
            "forced tracepoint mode should not attach BPF LSM"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let py = format!(
            r#"import os, signal, socket
os.kill(os.getpid(), signal.SIGSTOP)
left, right = socket.socketpair()
pid = os.fork()
if pid == 0:
    left.close()
    right.recv(4096)
    right.close()
    os.execv({hit:?}, [{hit:?}])
right.close()
with open({src:?}, "rb") as src:
    src.read()
left.send(b"x")
left.close()
_, status = os.waitpid(pid, 0)
raise SystemExit(0 if status == 0 else 1)
"#
        );
        let mut actor = std::process::Command::new("python3")
            .arg("-c")
            .arg(py)
            .spawn()
            .expect("spawn stopped socketpair actor");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        while rx.try_recv().is_ok() {}

        resume_and_wait(&mut actor);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("forked child should inherit label received through socketpair");
        assert!(v.target.ends_with("aptpsockhit"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF tracepoints"]
    fn tracepoint_unix_path_socket_fork_fd_flow_smoke() {
        let _guard = live_bpf_test_guard();
        if std::process::Command::new("python3")
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("skipping pathname unix socket smoke: python3 is not available");
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp = std::env::temp_dir().join(format!("actplane-tp-unix-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let sock_path = tmp.join("sock");
        let hit_path = tmp.join("aptpunixhit");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let sock = sock_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let policy = source_open_then_notify_exec_config_blob(&src, "aptpunixhit", label);
        let old_force = std::env::var_os("ACTPLANE_FORCE_TRACEPOINT");
        std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", "1");
        let loaded = Loader::load(&policy);
        if let Some(v) = old_force {
            std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", v);
        } else {
            std::env::remove_var("ACTPLANE_FORCE_TRACEPOINT");
        }
        let mut loader = loaded.expect("load tracepoint eBPF engine");
        assert!(
            !loader.enforce_mode(),
            "forced tracepoint mode should not attach BPF LSM"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let py = format!(
            r#"import os, signal, socket, time
os.kill(os.getpid(), signal.SIGSTOP)
try:
    os.unlink({sock:?})
except FileNotFoundError:
    pass
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind({sock:?})
srv.listen(1)
pid = os.fork()
if pid == 0:
    conn, _ = srv.accept()
    conn.recv(4096)
    conn.close()
    srv.close()
    os.execv({hit:?}, [{hit:?}])
with open({src:?}, "rb") as src:
    src.read()
cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
for _ in range(100):
    try:
        cli.connect({sock:?})
        break
    except OSError:
        time.sleep(0.01)
else:
    raise RuntimeError("connect failed")
cli.sendall(b"x")
cli.close()
srv.close()
_, status = os.waitpid(pid, 0)
raise SystemExit(0 if status == 0 else 1)
"#
        );
        let mut actor = std::process::Command::new("python3")
            .arg("-c")
            .arg(py)
            .spawn()
            .expect("spawn stopped pathname unix socket actor");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        while rx.try_recv().is_ok() {}

        resume_and_wait(&mut actor);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("forked child should inherit label received through pathname unix socket");
        assert!(v.target.ends_with("aptpunixhit"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF tracepoints"]
    fn tracepoint_unix_abstract_socket_fork_fd_flow_smoke() {
        let _guard = live_bpf_test_guard();
        if std::process::Command::new("python3")
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("skipping abstract unix socket smoke: python3 is not available");
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp = std::env::temp_dir().join(format!("actplane-tp-unix-abs-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let hit_path = tmp.join("aptpabshit");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let addr = format!("\0actplane-abstract-{}", std::process::id());
        let policy = source_open_then_notify_exec_config_blob(&src, "aptpabshit", label);
        let old_force = std::env::var_os("ACTPLANE_FORCE_TRACEPOINT");
        std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", "1");
        let loaded = Loader::load(&policy);
        if let Some(v) = old_force {
            std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", v);
        } else {
            std::env::remove_var("ACTPLANE_FORCE_TRACEPOINT");
        }
        let mut loader = loaded.expect("load tracepoint eBPF engine");
        assert!(
            !loader.enforce_mode(),
            "forced tracepoint mode should not attach BPF LSM"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let py = format!(
            r#"import os, signal, socket, time
addr = {addr:?}
os.kill(os.getpid(), signal.SIGSTOP)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(addr)
srv.listen(1)
pid = os.fork()
if pid == 0:
    conn, _ = srv.accept()
    conn.recv(4096)
    conn.close()
    srv.close()
    os.execv({hit:?}, [{hit:?}])
with open({src:?}, "rb") as src:
    src.read()
cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
for _ in range(100):
    try:
        cli.connect(addr)
        break
    except OSError:
        time.sleep(0.01)
else:
    raise RuntimeError("connect failed")
cli.sendall(b"x")
cli.close()
srv.close()
_, status = os.waitpid(pid, 0)
raise SystemExit(0 if status == 0 else 1)
"#
        );
        let mut actor = std::process::Command::new("python3")
            .arg("-c")
            .arg(py)
            .spawn()
            .expect("spawn stopped abstract unix socket actor");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        while rx.try_recv().is_ok() {}

        resume_and_wait(&mut actor);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("forked child should inherit label received through abstract unix socket");
        assert!(v.target.ends_with("aptpabshit"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF tracepoints"]
    fn tracepoint_unix_dgram_sendto_path_flow_smoke() {
        let _guard = live_bpf_test_guard();
        if std::process::Command::new("python3")
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("skipping pathname unix datagram smoke: python3 is not available");
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp =
            std::env::temp_dir().join(format!("actplane-tp-unix-dgram-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let sock_path = tmp.join("sock");
        let hit_path = tmp.join("aptpdgrhit");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let sock = sock_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let policy = source_open_then_notify_exec_config_blob(&src, "aptpdgrhit", label);
        let old_force = std::env::var_os("ACTPLANE_FORCE_TRACEPOINT");
        std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", "1");
        let loaded = Loader::load(&policy);
        if let Some(v) = old_force {
            std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", v);
        } else {
            std::env::remove_var("ACTPLANE_FORCE_TRACEPOINT");
        }
        let mut loader = loaded.expect("load tracepoint eBPF engine");
        assert!(
            !loader.enforce_mode(),
            "forced tracepoint mode should not attach BPF LSM"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let py = format!(
            r#"import os, signal, socket
os.kill(os.getpid(), signal.SIGSTOP)
try:
    os.unlink({sock:?})
except FileNotFoundError:
    pass
srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
srv.bind({sock:?})
pid = os.fork()
if pid == 0:
    srv.recvfrom(4096)
    srv.close()
    os.execv({hit:?}, [{hit:?}])
with open({src:?}, "rb") as src:
    src.read()
cli = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
cli.sendto(b"x", {sock:?})
cli.close()
srv.close()
_, status = os.waitpid(pid, 0)
raise SystemExit(0 if status == 0 else 1)
"#
        );
        let mut actor = std::process::Command::new("python3")
            .arg("-c")
            .arg(py)
            .spawn()
            .expect("spawn stopped pathname unix datagram actor");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        while rx.try_recv().is_ok() {}

        resume_and_wait(&mut actor);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("forked child should inherit label received through unix datagram sendto");
        assert!(v.target.ends_with("aptpdgrhit"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF tracepoints"]
    fn tracepoint_unix_dgram_sendmsg_abstract_flow_smoke() {
        let _guard = live_bpf_test_guard();
        let python_has_sendmsg = std::process::Command::new("python3")
            .arg("-c")
            .arg("import socket; raise SystemExit(0 if hasattr(socket.socket, 'sendmsg') else 1)")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !python_has_sendmsg {
            eprintln!("skipping abstract unix datagram sendmsg smoke: python3 socket.sendmsg is unavailable");
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp = std::env::temp_dir().join(format!("actplane-tp-unix-msg-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let hit_path = tmp.join("aptpmsgdhit");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let addr = format!("\0actplane-dgram-{}", std::process::id());
        let policy = source_open_then_notify_exec_config_blob(&src, "aptpmsgdhit", label);
        let old_force = std::env::var_os("ACTPLANE_FORCE_TRACEPOINT");
        std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", "1");
        let loaded = Loader::load(&policy);
        if let Some(v) = old_force {
            std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", v);
        } else {
            std::env::remove_var("ACTPLANE_FORCE_TRACEPOINT");
        }
        let mut loader = loaded.expect("load tracepoint eBPF engine");
        assert!(
            !loader.enforce_mode(),
            "forced tracepoint mode should not attach BPF LSM"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let py = format!(
            r#"import os, signal, socket
addr = {addr:?}
os.kill(os.getpid(), signal.SIGSTOP)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
srv.bind(addr)
pid = os.fork()
if pid == 0:
    srv.recvmsg(4096)
    srv.close()
    os.execv({hit:?}, [{hit:?}])
with open({src:?}, "rb") as src:
    src.read()
cli = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
cli.sendmsg([b"x"], [], 0, addr)
cli.close()
srv.close()
_, status = os.waitpid(pid, 0)
raise SystemExit(0 if status == 0 else 1)
"#
        );
        let mut actor = std::process::Command::new("python3")
            .arg("-c")
            .arg(py)
            .spawn()
            .expect("spawn stopped abstract unix datagram actor");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        while rx.try_recv().is_ok() {}

        resume_and_wait(&mut actor);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("forked child should inherit label received through unix datagram sendmsg");
        assert!(v.target.ends_with("aptpmsgdhit"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF tracepoints"]
    fn tracepoint_scm_rights_received_fd_flow_smoke() {
        let _guard = live_bpf_test_guard();
        let python_has_scm_rights = std::process::Command::new("python3")
            .arg("-c")
            .arg("import array, socket; raise SystemExit(0 if hasattr(socket, 'SCM_RIGHTS') and hasattr(socket.socket, 'sendmsg') and hasattr(socket.socket, 'recvmsg') else 1)")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !python_has_scm_rights {
            eprintln!("skipping SCM_RIGHTS smoke: python3 sendmsg/recvmsg is unavailable");
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp = std::env::temp_dir().join(format!("actplane-tp-scm-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let out_path = tmp.join("out");
        let hit_path = tmp.join("aptpscmhit");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let out = out_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let policy = source_open_then_notify_exec_config_blob(&src, "aptpscmhit", label);
        let old_force = std::env::var_os("ACTPLANE_FORCE_TRACEPOINT");
        std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", "1");
        let loaded = Loader::load(&policy);
        if let Some(v) = old_force {
            std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", v);
        } else {
            std::env::remove_var("ACTPLANE_FORCE_TRACEPOINT");
        }
        let mut loader = loaded.expect("load tracepoint eBPF engine");
        assert!(
            !loader.enforce_mode(),
            "forced tracepoint mode should not attach BPF LSM"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let py = format!(
            r#"import array, os, signal, socket
os.kill(os.getpid(), signal.SIGSTOP)
left, right = socket.socketpair()
out_fd = os.open({out:?}, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
pid = os.fork()
if pid == 0:
    left.close()
    fds = array.array("i")
    msg, ancdata, flags, addr = right.recvmsg(1, socket.CMSG_SPACE(fds.itemsize))
    for level, ctype, data in ancdata:
        if level == socket.SOL_SOCKET and ctype == socket.SCM_RIGHTS:
            fds.frombytes(data[:fds.itemsize])
            break
    if not fds:
        raise RuntimeError("missing received fd")
    os.write(fds[0], b"copied\n")
    os.close(fds[0])
    right.close()
    raise SystemExit(0)
right.close()
with open({src:?}, "rb") as src:
    src.read()
fds = array.array("i", [out_fd])
left.sendmsg([b"x"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, fds)])
left.close()
os.close(out_fd)
_, status = os.waitpid(pid, 0)
raise SystemExit(0 if status == 0 else 1)
"#
        );
        let mut actor = std::process::Command::new("python3")
            .arg("-c")
            .arg(py)
            .spawn()
            .expect("spawn stopped SCM_RIGHTS actor");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        while rx.try_recv().is_ok() {}

        resume_and_wait(&mut actor);
        assert!(
            out_path.is_file(),
            "SCM_RIGHTS actor did not create the output file"
        );
        while rx.try_recv().is_ok() {}

        let mut reader = spawn_stopped_shell(&format!("read _ < {out}; exec {hit}"));
        resume_and_wait(&mut reader);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("reader should inherit label written through SCM_RIGHTS fd");
        assert!(v.target.ends_with("aptpscmhit"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF tracepoints"]
    fn tracepoint_scm_rights_fifth_fd_flow_smoke() {
        let _guard = live_bpf_test_guard();
        let python_has_scm_rights = std::process::Command::new("python3")
            .arg("-c")
            .arg("import array, socket; raise SystemExit(0 if hasattr(socket, 'SCM_RIGHTS') and hasattr(socket.socket, 'sendmsg') and hasattr(socket.socket, 'recvmsg') else 1)")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !python_has_scm_rights {
            eprintln!("skipping SCM_RIGHTS fifth-fd smoke: python3 sendmsg/recvmsg is unavailable");
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp = std::env::temp_dir().join(format!("actplane-tp-scm5-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let out_path = tmp.join("out");
        let hit_path = tmp.join("aptpscm5hit");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let out = out_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let policy = source_open_then_notify_exec_config_blob(&src, "aptpscm5hit", label);
        let old_force = std::env::var_os("ACTPLANE_FORCE_TRACEPOINT");
        std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", "1");
        let loaded = Loader::load(&policy);
        if let Some(v) = old_force {
            std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", v);
        } else {
            std::env::remove_var("ACTPLANE_FORCE_TRACEPOINT");
        }
        let mut loader = loaded.expect("load tracepoint eBPF engine");
        assert!(
            !loader.enforce_mode(),
            "forced tracepoint mode should not attach BPF LSM"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let py = format!(
            r#"import array, os, signal, socket
os.kill(os.getpid(), signal.SIGSTOP)
left, right = socket.socketpair()
dummy_fds = [os.open(os.devnull, os.O_WRONLY) for _ in range(4)]
out_fd = os.open({out:?}, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
pid = os.fork()
if pid == 0:
    left.close()
    fds = array.array("i")
    msg, ancdata, flags, addr = right.recvmsg(1, socket.CMSG_SPACE(fds.itemsize * 5))
    for level, ctype, data in ancdata:
        if level == socket.SOL_SOCKET and ctype == socket.SCM_RIGHTS:
            fds.frombytes(data[:fds.itemsize * 5])
            break
    if len(fds) < 5:
        raise RuntimeError("missing received fd batch")
    os.write(fds[4], b"copied\n")
    for fd in fds:
        os.close(fd)
    right.close()
    raise SystemExit(0)
right.close()
with open({src:?}, "rb") as src:
    src.read()
fds = array.array("i", dummy_fds + [out_fd])
left.sendmsg([b"x"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, fds)])
left.close()
for fd in dummy_fds:
    os.close(fd)
os.close(out_fd)
_, status = os.waitpid(pid, 0)
raise SystemExit(0 if status == 0 else 1)
"#
        );
        let mut actor = std::process::Command::new("python3")
            .arg("-c")
            .arg(py)
            .spawn()
            .expect("spawn stopped SCM_RIGHTS fifth-fd actor");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        while rx.try_recv().is_ok() {}

        resume_and_wait(&mut actor);
        assert!(
            out_path.is_file(),
            "SCM_RIGHTS fifth-fd actor did not create the output file"
        );
        while rx.try_recv().is_ok() {}

        let mut reader = spawn_stopped_shell(&format!("read _ < {out}; exec {hit}"));
        resume_and_wait(&mut reader);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("reader should inherit label written through fifth SCM_RIGHTS fd");
        assert!(v.target.ends_with("aptpscm5hit"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF tracepoints"]
    fn tracepoint_scm_rights_socketpair_fd_identity_smoke() {
        let _guard = live_bpf_test_guard();
        let python_has_scm_rights = std::process::Command::new("python3")
            .arg("-c")
            .arg("import array, socket; raise SystemExit(0 if hasattr(socket, 'SCM_RIGHTS') and hasattr(socket.socket, 'sendmsg') and hasattr(socket.socket, 'recvmsg') else 1)")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !python_has_scm_rights {
            eprintln!(
                "skipping SCM_RIGHTS socketpair smoke: python3 sendmsg/recvmsg is unavailable"
            );
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp = std::env::temp_dir().join(format!("actplane-tp-scm-sock-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let hit_path = tmp.join("aptpscmsockhit");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let policy = source_open_then_notify_exec_config_blob(&src, "aptpscmsockhit", label);
        let old_force = std::env::var_os("ACTPLANE_FORCE_TRACEPOINT");
        std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", "1");
        let loaded = Loader::load(&policy);
        if let Some(v) = old_force {
            std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", v);
        } else {
            std::env::remove_var("ACTPLANE_FORCE_TRACEPOINT");
        }
        let mut loader = loaded.expect("load tracepoint eBPF engine");
        assert!(
            !loader.enforce_mode(),
            "forced tracepoint mode should not attach BPF LSM"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let py = format!(
            r#"import array, os, signal, socket
os.kill(os.getpid(), signal.SIGSTOP)
ctrl_parent, ctrl_child = socket.socketpair()
pid = os.fork()
if pid == 0:
    ctrl_parent.close()
    fds = array.array("i")
    msg, ancdata, flags, addr = ctrl_child.recvmsg(1, socket.CMSG_SPACE(fds.itemsize))
    for level, ctype, data in ancdata:
        if level == socket.SOL_SOCKET and ctype == socket.SCM_RIGHTS:
            fds.frombytes(data[:fds.itemsize])
            break
    if not fds:
        raise RuntimeError("missing received socket fd")
    os.read(fds[0], 1)
    os.execv({hit:?}, [{hit:?}])
ctrl_child.close()
data_parent, data_child = socket.socketpair()
fds = array.array("i", [data_child.fileno()])
ctrl_parent.sendmsg([b"x"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, fds)])
data_child.close()
with open({src:?}, "rb") as src:
    src.read()
data_parent.send(b"y")
data_parent.close()
ctrl_parent.close()
_, status = os.waitpid(pid, 0)
raise SystemExit(0 if os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0 else 1)
"#
        );
        let mut actor = std::process::Command::new("python3")
            .arg("-c")
            .arg(py)
            .spawn()
            .expect("spawn stopped SCM_RIGHTS socketpair actor");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        while rx.try_recv().is_ok() {}

        resume_and_wait(&mut actor);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("child should inherit label through SCM_RIGHTS socketpair fd");
        assert!(
            v.target.ends_with("aptpscmsockhit"),
            "target was {}",
            v.target
        );

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF tracepoints"]
    fn tracepoint_recv_endpoint_source_taints_reader_smoke() {
        let _guard = live_bpf_test_guard();
        if std::process::Command::new("python3")
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("skipping tracepoint recv flow smoke: python3 is not available");
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp = std::env::temp_dir().join(format!("actplane-tp-recv-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let hit_path = tmp.join("aptprecvhit");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");
        let hit = hit_path.to_string_lossy().to_string();
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind listener");
        let port = listener.local_addr().expect("listener addr").port();
        let loopback = 127u32 | (1u32 << 24);
        let policy = source_recv_then_notify_exec_config_blob(loopback, "aptprecvhit", label);
        let old_force = std::env::var_os("ACTPLANE_FORCE_TRACEPOINT");
        std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", "1");
        let loaded = Loader::load(&policy);
        if let Some(v) = old_force {
            std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", v);
        } else {
            std::env::remove_var("ACTPLANE_FORCE_TRACEPOINT");
        }
        let mut loader = loaded.expect("load tracepoint eBPF engine");
        assert!(
            !loader.enforce_mode(),
            "forced tracepoint mode should not attach BPF LSM"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let py = format!(
            r#"import os, signal, socket
os.kill(os.getpid(), signal.SIGSTOP)
s = socket.create_connection(("127.0.0.1", {port}))
s.recv(4096)
s.close()
os.execv({hit:?}, [{hit:?}])
"#
        );
        let mut reader = std::process::Command::new("python3")
            .arg("-c")
            .arg(py)
            .spawn()
            .expect("spawn stopped tracepoint TCP reader");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        wait_until_stopped(&reader);
        let rc = unsafe { libc::kill(reader.id() as i32, libc::SIGCONT) };
        assert_eq!(rc, 0, "resume tracepoint TCP reader");
        let (mut stream, _addr) = listener.accept().expect("accept TCP reader");
        use std::io::Write;
        stream
            .write_all(b"network-secret\n")
            .expect("write to reader");
        drop(stream);
        let status = reader.wait().expect("wait TCP reader");
        assert!(status.success(), "reader status {status:?}");

        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("tracepoint recv source should taint reader before exec");
        assert!(v.target.ends_with("aptprecvhit"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF tracepoints"]
    fn tracepoint_udp_recvfrom_endpoint_source_taints_reader_smoke() {
        let _guard = live_bpf_test_guard();
        if std::process::Command::new("python3")
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("skipping tracepoint UDP recvfrom smoke: python3 is not available");
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp = std::env::temp_dir().join(format!("actplane-tp-udp-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let hit_path = tmp.join("aptpudphit");
        let port_path = tmp.join("port");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");
        let hit = hit_path.to_string_lossy().to_string();
        let port_file = port_path.to_string_lossy().to_string();
        let loopback = 127u32 | (1u32 << 24);
        let policy = source_recv_then_notify_exec_config_blob(loopback, "aptpudphit", label);
        let old_force = std::env::var_os("ACTPLANE_FORCE_TRACEPOINT");
        std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", "1");
        let loaded = Loader::load(&policy);
        if let Some(v) = old_force {
            std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", v);
        } else {
            std::env::remove_var("ACTPLANE_FORCE_TRACEPOINT");
        }
        let mut loader = loaded.expect("load tracepoint eBPF engine");
        assert!(
            !loader.enforce_mode(),
            "forced tracepoint mode should not attach BPF LSM"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let py = format!(
            r#"import os, signal, socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
with open({port_file:?}, "w", encoding="utf-8") as f:
    f.write(str(s.getsockname()[1]))
    f.flush()
os.kill(os.getpid(), signal.SIGSTOP)
s.recvfrom(4096)
s.close()
os.execv({hit:?}, [{hit:?}])
"#
        );
        let mut reader = std::process::Command::new("python3")
            .arg("-c")
            .arg(py)
            .spawn()
            .expect("spawn stopped tracepoint UDP reader");

        let mut port = None;
        for _ in 0..200 {
            match std::fs::read_to_string(&port_path) {
                Ok(s) => {
                    if let Ok(p) = s.trim().parse::<u16>() {
                        port = Some(p);
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        }
        let port = port.expect("UDP reader should publish bound port");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        while rx.try_recv().is_ok() {}

        let sender = std::net::UdpSocket::bind(("127.0.0.1", 0)).expect("bind UDP sender");
        sender
            .send_to(b"network-secret\n", ("127.0.0.1", port))
            .expect("send UDP packet");
        resume_and_wait(&mut reader);

        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("tracepoint UDP recvfrom source should taint reader before exec");
        assert!(v.target.ends_with("aptpudphit"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF tracepoints"]
    fn tracepoint_udp_recvmsg_endpoint_source_taints_reader_smoke() {
        let _guard = live_bpf_test_guard();
        let python_has_recvmsg = std::process::Command::new("python3")
            .arg("-c")
            .arg("import socket; raise SystemExit(0 if hasattr(socket.socket, 'recvmsg') else 1)")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !python_has_recvmsg {
            eprintln!(
                "skipping tracepoint UDP recvmsg smoke: python3 socket.recvmsg is unavailable"
            );
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp = std::env::temp_dir().join(format!("actplane-tp-udpmsg-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let hit_path = tmp.join("aptpmsghit");
        let port_path = tmp.join("port");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");
        let hit = hit_path.to_string_lossy().to_string();
        let port_file = port_path.to_string_lossy().to_string();
        let loopback = 127u32 | (1u32 << 24);
        let policy = source_recv_then_notify_exec_config_blob(loopback, "aptpmsghit", label);
        let old_force = std::env::var_os("ACTPLANE_FORCE_TRACEPOINT");
        std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", "1");
        let loaded = Loader::load(&policy);
        if let Some(v) = old_force {
            std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", v);
        } else {
            std::env::remove_var("ACTPLANE_FORCE_TRACEPOINT");
        }
        let mut loader = loaded.expect("load tracepoint eBPF engine");
        assert!(
            !loader.enforce_mode(),
            "forced tracepoint mode should not attach BPF LSM"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let py = format!(
            r#"import os, signal, socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
with open({port_file:?}, "w", encoding="utf-8") as f:
    f.write(str(s.getsockname()[1]))
    f.flush()
os.kill(os.getpid(), signal.SIGSTOP)
s.recvmsg(4096)
s.close()
os.execv({hit:?}, [{hit:?}])
"#
        );
        let mut reader = std::process::Command::new("python3")
            .arg("-c")
            .arg(py)
            .spawn()
            .expect("spawn stopped tracepoint UDP recvmsg reader");

        let mut port = None;
        for _ in 0..200 {
            match std::fs::read_to_string(&port_path) {
                Ok(s) => {
                    if let Ok(p) = s.trim().parse::<u16>() {
                        port = Some(p);
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        }
        let port = port.expect("UDP recvmsg reader should publish bound port");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        while rx.try_recv().is_ok() {}

        let sender = std::net::UdpSocket::bind(("127.0.0.1", 0)).expect("bind UDP sender");
        sender
            .send_to(b"network-secret\n", ("127.0.0.1", port))
            .expect("send UDP packet");
        resume_and_wait(&mut reader);

        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("tracepoint UDP recvmsg source should taint reader before exec");
        assert!(v.target.ends_with("aptpmsghit"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF tracepoints"]
    fn tracepoint_splice_fd_flow_smoke() {
        let _guard = live_bpf_test_guard();
        let python_has_splice = std::process::Command::new("python3")
            .arg("-c")
            .arg("import os; raise SystemExit(0 if hasattr(os, 'splice') else 1)")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !python_has_splice {
            eprintln!("skipping splice fd-flow smoke: python3 os.splice is not available");
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp = std::env::temp_dir().join(format!("actplane-tp-splice-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let out_path = tmp.join("out");
        let hit_path = tmp.join("aptpsplicehit");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let out = out_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let policy = source_open_then_notify_exec_config_blob(&src, "aptpsplicehit", label);
        let old_force = std::env::var_os("ACTPLANE_FORCE_TRACEPOINT");
        std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", "1");
        let loaded = Loader::load(&policy);
        if let Some(v) = old_force {
            std::env::set_var("ACTPLANE_FORCE_TRACEPOINT", v);
        } else {
            std::env::remove_var("ACTPLANE_FORCE_TRACEPOINT");
        }
        let mut loader = loaded.expect("load tracepoint eBPF engine");
        assert!(
            !loader.enforce_mode(),
            "forced tracepoint mode should not attach BPF LSM"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let py = format!(
            r#"import os, signal
os.kill(os.getpid(), signal.SIGSTOP)
r_fd, w_fd = os.pipe()
out_fd = os.open({out:?}, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
src_fd = os.open({src:?}, os.O_RDONLY)
try:
    os.splice(src_fd, w_fd, 4096)
    os.close(w_fd)
    w_fd = -1
    os.splice(r_fd, out_fd, 4096)
finally:
    for fd in (src_fd, out_fd, r_fd, w_fd):
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
"#
        );
        let mut writer = std::process::Command::new("python3")
            .arg("-c")
            .arg(py)
            .spawn()
            .expect("spawn stopped splice writer");
        let mut reader = spawn_stopped_shell(&format!("read _ < {out}; exec {hit}"));

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        resume_and_wait(&mut writer);
        assert!(
            out_path.is_file(),
            "writer did not create the output file before reader ran"
        );
        while rx.try_recv().is_ok() {}

        resume_and_wait(&mut reader);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("tracepoint reader should inherit label written through splice");
        assert!(
            v.target.ends_with("aptpsplicehit"),
            "target was {}",
            v.target
        );

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF, active BPF LSM, and loads live eBPF programs"]
    fn lsm_recv_endpoint_source_taints_reader_smoke() {
        if !bpf_lsm_active() {
            eprintln!("skipping LSM recv flow smoke: bpf LSM is not active");
            return;
        }
        if !std::path::Path::new("/bin/bash").exists() {
            eprintln!("skipping LSM recv flow smoke: /bin/bash is not available");
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let tmp = std::env::temp_dir().join(format!("actplane-lsm-recv-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let hit_path = tmp.join("aprecvhit");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");
        let hit = hit_path.to_string_lossy().to_string();
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind listener");
        let port = listener.local_addr().expect("listener addr").port();
        let loopback = 127u32 | (1u32 << 24);
        let policy = source_recv_then_notify_exec_config_blob(loopback, "aprecvhit", label);
        let mut loader = Loader::load(&policy).expect("load eBPF engine");
        assert!(
            loader.enforce_mode(),
            "BPF LSM should be active for this test"
        );
        loader
            .bind_state(
                caller_pid,
                caller_pid as u32,
                CapState {
                    scope_id: 1,
                    target_mask: TARGET_SELF | TARGET_CHILD,
                    ..CapState::default()
                },
            )
            .expect("bind active unlabeled caller domain");

        let mut reader = std::process::Command::new("/bin/bash")
            .arg("-c")
            .arg(format!(
                "kill -STOP $$; exec 3<>/dev/tcp/127.0.0.1/{port}; IFS= read -r _ <&3; exec {hit}"
            ))
            .spawn()
            .expect("spawn stopped TCP reader");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        wait_until_stopped(&reader);
        let rc = unsafe { libc::kill(reader.id() as i32, libc::SIGCONT) };
        assert_eq!(rc, 0, "resume TCP reader");
        let (mut stream, _addr) = listener.accept().expect("accept TCP reader");
        use std::io::Write;
        stream
            .write_all(b"network-secret\n")
            .expect("write to reader");
        drop(stream);
        let status = reader.wait().expect("wait TCP reader");
        assert!(status.success(), "reader status {status:?}");

        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("recv source should taint reader before exec");
        assert!(v.target.ends_with("aprecvhit"), "target was {}", v.target);
        assert_eq!(v.rule_id, 0);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF, active BPF LSM, and loads live eBPF programs"]
    fn lsm_recv_endpoint_block_smoke() {
        if !bpf_lsm_active() {
            eprintln!("skipping LSM recv block smoke: bpf LSM is not active");
            return;
        }
        if !std::path::Path::new("/bin/bash").exists() {
            eprintln!("skipping LSM recv block smoke: /bin/bash is not available");
            return;
        }

        let label = 1;
        let caller_pid = std::process::id() as i32;
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind listener");
        let port = listener.local_addr().expect("listener addr").port();
        let loopback = 127u32 | (1u32 << 24);
        let policy = block_recv_endpoint_config_blob(loopback, label);
        let mut loader = Loader::load(&policy).expect("load eBPF engine");
        assert!(
            loader.enforce_mode(),
            "BPF LSM should be active for this test"
        );
        loader
            .seed_label(caller_pid, label)
            .expect("seed labeled caller domain");

        let mut reader = std::process::Command::new("/bin/bash")
            .arg("-c")
            .arg(format!(
                "kill -STOP $$; exec 3<>/dev/tcp/127.0.0.1/{port}; if IFS= read -r _ <&3; then exit 42; else exit 0; fi"
            ))
            .spawn()
            .expect("spawn stopped TCP reader");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        wait_until_stopped(&reader);
        let rc = unsafe { libc::kill(reader.id() as i32, libc::SIGCONT) };
        assert_eq!(rc, 0, "resume TCP reader");
        let (mut stream, _addr) = listener.accept().expect("accept TCP reader");
        use std::io::Write;
        let _ = stream.write_all(b"network-secret\n");
        drop(stream);
        let status = reader.wait().expect("wait TCP reader");
        assert!(status.success(), "reader status {status:?}");

        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("recv rule should block reader");
        assert!(v.blocked, "recv violation was not blocked: {v:?}");
        assert_eq!(v.rule_id, 0);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF programs"]
    fn sibling_domain_file_labels_do_not_collide_smoke() {
        let _guard = live_bpf_test_guard();
        let empty = empty_config_blob();
        let caller_pid = std::process::id() as i32;
        let domain_a = 300;
        let domain_b = 400;
        let label = 1;

        let tmp = std::env::temp_dir().join(format!(
            "actplane-label-domain-smoke-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let shared_path = tmp.join("shared");
        let hit_path = tmp.join("aplabel");
        std::fs::write(&src_path, "secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let src = src_path.to_string_lossy().to_string();
        let shared = shared_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let policy_a_source = source_open_any_config_blob(label);
        let policy_b_rule = notify_exec_if_label_config_blob("aplabel", label);
        let policy_b_source = source_open_any_config_blob(label);

        let mut loader = Loader::load_with_hook_reserve(&empty, HookReserve::runtime_file_delta())
            .expect("load eBPF engine with file-flow reserve");
        let domain_a_state = CapState {
            scope_id: 1,
            authority_mask: AUTH_ADD_LABEL,
            target_mask: TARGET_SELF,
            label_mask: label,
            ..CapState::default()
        };
        let domain_b_state = CapState {
            scope_id: 1,
            authority_mask: AUTH_ADD_LABEL | AUTH_BIND_RULE,
            target_mask: TARGET_SELF,
            label_mask: label,
            ..CapState::default()
        };

        loader
            .bind_state(caller_pid, domain_a, domain_a_state)
            .expect("bind caller to domain A");
        let handle = loader.reload_handle().expect("policy delta handle");
        handle
            .append_policy_delta(caller_pid, domain_a, &policy_a_source)
            .expect("append domain A source");

        loader
            .bind_state(caller_pid, domain_b, domain_b_state)
            .expect("bind caller to domain B");
        handle
            .append_policy_delta(caller_pid, domain_b, &policy_b_rule)
            .expect("append domain B rule");

        let mut writer = spawn_stopped_shell(&format!("cat {src} > {shared}"));
        loader
            .bind_state(writer.id() as i32, domain_a, domain_a_state)
            .expect("bind writer to domain A");

        let mut sibling_reader = spawn_stopped_shell(&format!("read _ < {shared}; exec {hit}"));
        loader
            .bind_state(sibling_reader.id() as i32, domain_b, domain_b_state)
            .expect("bind reader to domain B");

        let mut local_reader = spawn_stopped_shell(&format!("read _ < {shared}; exec {hit}"));
        loader
            .bind_state(local_reader.id() as i32, domain_b, domain_b_state)
            .expect("bind local reader to domain B");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        resume_and_wait(&mut writer);
        resume_and_wait(&mut sibling_reader);
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(300))
                .is_err(),
            "domain B observed domain A's file label bit"
        );

        while rx.try_recv().is_ok() {}
        handle
            .append_policy_delta(caller_pid, domain_b, &policy_b_source)
            .expect("append domain B source");
        resume_and_wait(&mut local_reader);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("domain B local source violation");
        assert!(v.target.ends_with("aplabel"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF programs"]
    fn binding_domain_resets_inherited_process_labels_smoke() {
        let empty = empty_config_blob();
        let label = 1;
        let caller_pid = std::process::id() as i32;
        let child_domain = 500;
        let policy = notify_exec_if_label_config_blob("apbindlabel", label);

        let tmp = std::env::temp_dir().join(format!("actplane-bind-label-smoke-{}", caller_pid));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let hit_path = tmp.join("apbindlabel");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let mut loader = Loader::load(&empty).expect("load eBPF engine");
        loader
            .seed_label(caller_pid, label)
            .expect("seed caller with inherited label");

        let mut reset_child = spawn_stopped_exec(&hit_path);

        loader
            .bind_state(
                caller_pid,
                child_domain,
                CapState {
                    scope_id: 1,
                    authority_mask: AUTH_BIND_RULE,
                    target_mask: TARGET_SELF,
                    ..CapState::default()
                },
            )
            .expect("bind caller to child domain");
        let handle = loader.reload_handle().expect("policy delta handle");
        handle
            .append_policy_delta(caller_pid, child_domain, &policy)
            .expect("append child domain label rule");

        loader
            .bind_state(reset_child.id() as i32, child_domain, CapState::default())
            .expect("bind child with clean process labels");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        resume_and_wait(&mut reset_child);
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(300))
                .is_err(),
            "new domain saw process label inherited from old domain"
        );

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");

        let mut loader = Loader::load(&empty).expect("load eBPF engine");
        loader
            .bind_state(
                caller_pid,
                child_domain,
                CapState {
                    scope_id: 1,
                    authority_mask: AUTH_BIND_RULE,
                    target_mask: TARGET_SELF,
                    ..CapState::default()
                },
            )
            .expect("bind caller to child domain");
        let handle = loader.reload_handle().expect("policy delta handle");
        handle
            .append_policy_delta(caller_pid, child_domain, &policy)
            .expect("append child domain label rule");

        let mut labeled_child = spawn_stopped_exec(&hit_path);
        loader
            .bind_state(
                labeled_child.id() as i32,
                child_domain,
                CapState {
                    labels: label,
                    ..CapState::default()
                },
            )
            .expect("bind child with explicit initial label");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        resume_and_wait(&mut labeled_child);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("explicit initial label violation");
        assert!(v.target.ends_with("apbindlabel"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF programs"]
    fn local_domain_process_labels_do_not_satisfy_global_rules_smoke() {
        let label = 1;
        let caller_pid = std::process::id() as i32;
        let local_domain = 600;
        let global_src = format!("/tmp/apglsrc{caller_pid}");
        let local_src = format!("/tmp/aplcsrc{caller_pid}");
        let hit_name = format!("apglhit{caller_pid}");
        let hit_path = format!("/tmp/{hit_name}");

        std::fs::write(&global_src, "global\n").expect("write global source");
        std::fs::write(&local_src, "local\n").expect("write local source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let global_policy = source_open_then_notify_exec_config_blob(&global_src, &hit_name, label);
        let local_source = source_open_exact_config_blob(label, &local_src);

        let mut loader = Loader::load(&global_policy).expect("load eBPF engine");
        let local_state = CapState {
            scope_id: 1,
            authority_mask: AUTH_ADD_LABEL,
            target_mask: TARGET_SELF,
            label_mask: label,
            ..CapState::default()
        };
        loader
            .bind_state(caller_pid, local_domain, local_state)
            .expect("bind caller to local domain");
        let handle = loader.reload_handle().expect("policy delta handle");
        handle
            .append_policy_delta(caller_pid, local_domain, &local_source)
            .expect("append local source");

        let mut local_labeled =
            spawn_stopped_shell(&format!("read _ < {local_src}; exec {hit_path}"));
        loader
            .bind_state(local_labeled.id() as i32, local_domain, local_state)
            .expect("bind local-labeled child");
        let mut global_labeled =
            spawn_stopped_shell(&format!("read _ < {global_src}; exec {hit_path}"));
        loader
            .bind_state(global_labeled.id() as i32, local_domain, local_state)
            .expect("bind global-labeled child");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        resume_and_wait(&mut local_labeled);
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(300))
                .is_err(),
            "domain-local process label satisfied a global rule"
        );

        while rx.try_recv().is_ok() {}
        resume_and_wait(&mut global_labeled);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("global source violation");
        assert!(v.target.ends_with(&hit_name), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_file(&global_src);
        let _ = std::fs::remove_file(&local_src);
        let _ = std::fs::remove_file(&hit_path);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF programs"]
    fn append_policy_delta_scopes_to_target_domain_and_descendants_smoke() {
        let empty = empty_config_blob();
        let policy = notify_exec_config_blob("apdomain");
        let caller_pid = std::process::id() as i32;
        let domain_a = 100;
        let domain_child = 101;
        let domain_sibling = 200;

        let tmp =
            std::env::temp_dir().join(format!("actplane-domain-smoke-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let hit_path = tmp.join("apdomain");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let mut loader = Loader::load(&empty).expect("load eBPF engine");
        let domain_a_state = CapState {
            scope_id: 1,
            authority_mask: AUTH_BIND_RULE,
            target_mask: TARGET_SELF,
            ..CapState::default()
        };
        loader
            .bind_state(caller_pid, domain_a, domain_a_state)
            .expect("bind caller domain");

        let mut in_domain = spawn_stopped_exec(&hit_path);
        loader
            .bind_state(in_domain.id() as i32, domain_a, domain_a_state)
            .expect("bind target domain child");

        let mut in_descendant = spawn_stopped_exec(&hit_path);
        loader
            .bind_state(
                in_descendant.id() as i32,
                domain_child,
                CapState {
                    parent: domain_a,
                    scope_id: 2,
                    ..CapState::default()
                },
            )
            .expect("bind descendant domain child");

        let mut in_sibling = spawn_stopped_exec(&hit_path);
        loader
            .bind_state(
                in_sibling.id() as i32,
                domain_sibling,
                CapState {
                    scope_id: 1,
                    ..CapState::default()
                },
            )
            .expect("bind sibling domain child");

        let handle = loader.reload_handle().expect("policy delta handle");
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        handle
            .append_policy_delta(caller_pid, domain_a, &policy)
            .expect("append admitted domain-local rule");

        resume_and_wait(&mut in_domain);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("target domain violation");
        assert!(v.target.ends_with("apdomain"), "target was {}", v.target);

        resume_and_wait(&mut in_descendant);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("descendant domain violation");
        assert!(v.target.ends_with("apdomain"), "target was {}", v.target);

        while rx.try_recv().is_ok() {}
        resume_and_wait(&mut in_sibling);
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(300))
                .is_err(),
            "sibling domain matched a target-local rule"
        );

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF programs"]
    fn ancestor_domain_dynamic_labels_apply_in_child_smoke() {
        let _guard = live_bpf_test_guard();
        let empty = empty_config_blob();
        let label = 1;
        let caller_pid = std::process::id() as i32;
        let parent_domain = 700;
        let child_domain = 701;

        let tmp = std::env::temp_dir().join(format!(
            "actplane-ancestor-domain-smoke-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let hit_path = tmp.join("apancestor");
        std::fs::write(&src_path, "parent-domain secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");
        let src = src_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let policy = source_open_then_notify_exec_config_blob(&src, "apancestor", label);

        let mut loader = Loader::load(&empty).expect("load eBPF engine");
        let parent_state = CapState {
            scope_id: 1,
            authority_mask: AUTH_ADD_LABEL | AUTH_BIND_RULE,
            target_mask: TARGET_SELF,
            label_mask: label,
            ..CapState::default()
        };
        loader
            .bind_state(caller_pid, parent_domain, parent_state)
            .expect("bind caller to parent domain");
        let handle = loader.reload_handle().expect("policy delta handle");
        handle
            .append_policy_delta(caller_pid, parent_domain, &policy)
            .expect("append parent-domain source and rule");

        let mut child = spawn_stopped_shell(&format!("read _ < {src}; exec {hit}"));
        loader
            .bind_state(
                child.id() as i32,
                child_domain,
                CapState {
                    parent: parent_domain,
                    scope_id: 2,
                    ..CapState::default()
                },
            )
            .expect("bind child domain below parent");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        resume_and_wait(&mut child);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("parent-domain rule matched descendant dynamic label");
        assert!(v.target.ends_with("apancestor"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF programs"]
    fn domain_handle_binds_subagent_child_domain_smoke() {
        let empty = empty_config_blob();
        let policy = notify_exec_config_blob("apchilddom");
        let caller_pid = std::process::id() as i32;
        let parent_domain = caller_pid as u32;
        let domain_child = parent_domain + 1000;
        let domain_sibling = parent_domain + 1001;

        let tmp = std::env::temp_dir().join(format!(
            "actplane-child-domain-smoke-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let hit_path = tmp.join("apchilddom");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");

        let mut loader = Loader::load(&empty).expect("load eBPF engine");
        loader
            .seed_label(caller_pid, 1)
            .expect("seed parent agent domain");
        let handle = loader.reload_handle().expect("policy delta handle");
        let domains = loader.domain_handle().expect("domain handle");

        let mut in_child = spawn_stopped_exec(&hit_path);
        domains
            .bind_child_domain(ChildDomainSpec {
                parent_pid: caller_pid,
                parent_id: parent_domain,
                child_id: domain_child,
                pid: in_child.id() as i32,
                scope_id: 2,
                authority_mask: AUTH_BIND_RULE,
                target_mask: TARGET_SELF,
                ..ChildDomainSpec::default()
            })
            .expect("bind child domain through handle");

        let mut in_sibling = spawn_stopped_exec(&hit_path);
        domains
            .bind_child_domain(ChildDomainSpec {
                parent_pid: caller_pid,
                parent_id: parent_domain,
                child_id: domain_sibling,
                pid: in_sibling.id() as i32,
                scope_id: 2,
                authority_mask: AUTH_BIND_RULE,
                target_mask: TARGET_SELF,
                ..ChildDomainSpec::default()
            })
            .expect("bind sibling domain through handle");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        handle
            .append_policy_delta(caller_pid, domain_child, &policy)
            .expect("append rule to child domain through admitted path");

        resume_and_wait(&mut in_child);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("child domain violation");
        assert!(v.target.ends_with("apchilddom"), "target was {}", v.target);

        while rx.try_recv().is_ok() {}
        resume_and_wait(&mut in_sibling);
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(300))
                .is_err(),
            "sibling child domain matched a rule appended to another child domain"
        );

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF programs"]
    fn seeded_parent_can_append_child_source_policy_smoke() {
        let empty = empty_config_blob();
        let label = 1;
        let caller_pid = std::process::id() as i32;
        let parent_domain = caller_pid as u32;
        let child_domain = parent_domain + 2000;

        let tmp = std::env::temp_dir().join(format!(
            "actplane-child-source-policy-smoke-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src_path = tmp.join("src");
        let hit_path = tmp.join("apseedchild");
        std::fs::write(&src_path, "child secret\n").expect("write source");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");
        let src = src_path.to_string_lossy().to_string();
        let hit = hit_path.to_string_lossy().to_string();
        let policy = source_open_then_notify_exec_config_blob(&src, "apseedchild", label);

        let mut loader = Loader::load_with_hook_reserve(&empty, HookReserve::runtime_file_delta())
            .expect("load eBPF engine with file-flow reserve");
        loader
            .seed_label(caller_pid, 1)
            .expect("seed parent agent domain");
        let handle = loader.reload_handle().expect("policy delta handle");
        let domains = loader.domain_handle().expect("domain handle");

        let mut child = spawn_stopped_shell(&format!("read _ < {src}; exec {hit}"));
        domains
            .bind_child_domain(ChildDomainSpec {
                parent_pid: caller_pid,
                parent_id: parent_domain,
                child_id: child_domain,
                pid: child.id() as i32,
                scope_id: 2,
                authority_mask: AUTH_BIND_RULE,
                target_mask: TARGET_SELF,
                ..ChildDomainSpec::default()
            })
            .expect("bind child domain through handle");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        handle
            .append_policy_delta(caller_pid, child_domain, &policy)
            .expect("seeded parent appends child source+rule policy");

        resume_and_wait(&mut child);
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("child source policy violation");
        assert!(v.target.ends_with("apseedchild"), "target was {}", v.target);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF programs"]
    fn append_policy_delta_admits_self_rule_smoke() {
        let empty = empty_config_blob();
        let policy = notify_exec_config_blob("aprladd");
        let target_id = 42;

        let mut loader = Loader::load(&empty).expect("load eBPF engine");
        let handle = loader.reload_handle().expect("policy delta handle");
        let caller_pid = handle
            .register_current_pid_alias(std::process::id() as i32)
            .expect("BPF-visible caller pid");
        loader
            .bind_state(
                caller_pid,
                target_id,
                CapState {
                    scope_id: 1,
                    authority_mask: AUTH_BIND_RULE,
                    target_mask: TARGET_SELF,
                    ..CapState::default()
                },
            )
            .expect("bind caller domain");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        handle
            .append_policy_delta(caller_pid, target_id, &policy)
            .expect("append admitted rule");

        let tmp =
            std::env::temp_dir().join(format!("actplane-append-smoke-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let hit_path = tmp.join("aprladd");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");
        let status = std::process::Command::new(&hit_path)
            .status()
            .expect("run matching executable");
        assert!(status.success());

        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("violation from appended rule");
        assert!(v.target.ends_with("aprladd"), "target was {}", v.target);
        assert_eq!(v.rule_id, 0);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF, active BPF LSM, and loads live eBPF programs"]
    fn immutable_snapshot_add_edit_delete_same_process_smoke() {
        use std::io::Write;

        let _guard = live_bpf_test_guard_for_profile("minimal");
        let snapshot_rule_uid = 101;
        let tmp = std::env::temp_dir().join(format!(
            "actplane-snapshot-replace-smoke-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let first = tmp.join("first.txt");
        let second = tmp.join("second.txt");
        std::fs::write(&first, b"").expect("pre-create first target");
        std::fs::write(&second, b"").expect("pre-create second target");
        let first_text = first.to_string_lossy().to_string();
        let second_text = second.to_string_lossy().to_string();
        let first_rule_target = first.file_name().unwrap().to_string_lossy().to_string();
        let second_rule_target = second.file_name().unwrap().to_string_lossy().to_string();

        let reserve = HookReserve::snapshot_profile_for_policies(&[])
            .expect("construct V1 snapshot hook profile");
        let mut loader = Loader::load_with_hook_reserve(&empty_config_blob(), reserve)
            .expect("load eBPF snapshot engine");
        let handle = loader.reload_handle().expect("snapshot handle");
        let caller_pid = handle
            .register_current_pid_alias(std::process::id() as i32)
            .expect("BPF-visible caller pid");
        let target_id = caller_pid as u32 + 3000;
        loader
            .bind_state(
                caller_pid,
                target_id,
                CapState {
                    scope_id: 1,
                    authority_mask: AUTH_REPLACE_SNAPSHOT,
                    target_mask: TARGET_SELF,
                    ..CapState::default()
                },
            )
            .expect("bind trusted snapshot controller");
        assert_ne!(
            handle.policy_features & FEAT_WRITE_RULES,
            0,
            "snapshot profile must reserve write sink hooks"
        );

        let perform = |path: &str| match std::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .and_then(|mut file| file.write_all(b"x"))
        {
            Ok(()) => "allowed".to_string(),
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                "blocked".to_string()
            }
            Err(error) => panic!("write {path}: {error}"),
        };

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        let expected = handle
            .snapshot_expectation(target_id)
            .expect("initial expectation");
        handle
            .stage_policy_snapshot(
                caller_pid,
                target_id,
                1,
                expected,
                &block_write_config_blob(&first_rule_target, snapshot_rule_uid),
            )
            .expect("stage ADD snapshot");
        let first_active = handle
            .commit_policy_snapshot(caller_pid, target_id, 1, expected)
            .expect("commit ADD snapshot");
        assert_eq!(
            handle.domain_for_pid(caller_pid).expect("caller domain"),
            Some(target_id)
        );
        let first_result = perform(&first_text);
        assert_eq!(
            first_result,
            "blocked",
            "snapshot stats called={}, active={}, lookup={}, hit={}",
            handle.snapshot_stat(3).unwrap_or_default(),
            handle.snapshot_stat(0).unwrap_or_default(),
            handle.snapshot_stat(1).unwrap_or_default(),
            handle.snapshot_stat(2).unwrap_or_default(),
        );
        let first_event = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("ADD snapshot event");
        assert_eq!(first_event.pid, caller_pid);
        assert_eq!(first_event.policy_snapshot_id, 1);
        assert_eq!(first_event.policy_epoch, first_active.epoch);
        assert_eq!(first_event.rule_uid, snapshot_rule_uid as u64);

        let expected = handle
            .snapshot_expectation(target_id)
            .expect("EDIT expectation");
        handle
            .stage_policy_snapshot(
                caller_pid,
                target_id,
                2,
                expected,
                &block_write_config_blob(&second_rule_target, snapshot_rule_uid),
            )
            .expect("stage EDIT snapshot");
        let second_active = handle
            .commit_policy_snapshot(caller_pid, target_id, 2, expected)
            .expect("commit EDIT snapshot");
        assert_eq!(perform(&first_text), "allowed");
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(300))
                .is_err(),
            "old rule still matched after EDIT"
        );
        assert_eq!(perform(&second_text), "blocked");
        let second_event = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("EDIT snapshot event");
        assert_eq!(second_event.pid, caller_pid);
        assert_eq!(second_event.policy_snapshot_id, 2);
        assert_eq!(second_event.policy_epoch, second_active.epoch);
        assert_eq!(second_event.rule_uid, snapshot_rule_uid as u64);

        let expected = handle
            .snapshot_expectation(target_id)
            .expect("DELETE expectation");
        handle
            .stage_policy_snapshot(caller_pid, target_id, 3, expected, &empty_config_blob())
            .expect("stage DELETE snapshot");
        handle
            .commit_policy_snapshot(caller_pid, target_id, 3, expected)
            .expect("commit DELETE snapshot");
        assert_eq!(perform(&second_text), "allowed");
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(300))
                .is_err(),
            "deleted rule still matched"
        );

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF, active BPF LSM, and loads live eBPF programs"]
    fn atomic_rule_patch_edit_delete_same_process_smoke() {
        use std::io::Write;

        let _guard = live_bpf_test_guard_for_profile("minimal");
        const SNAPSHOT_ID: u64 = 1;
        const RULE_ID: u32 = 701;
        const SOURCE_RULE_ID: u32 = 91;
        const BASE_DIGEST: u64 = 0x11aabbccdd;
        const EDIT_DIGEST: u64 = 0x22aabbccdd;

        let tmp =
            std::env::temp_dir().join(format!("actplane-rule-patch-smoke-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let first = tmp.join("first.txt");
        let second = tmp.join("second.txt");
        let fallback = tmp.join("fallback.txt");
        std::fs::write(&first, b"").expect("pre-create first target");
        std::fs::write(&second, b"").expect("pre-create second target");
        std::fs::write(&fallback, b"").expect("pre-create fallback target");
        let first_text = first.to_string_lossy().to_string();
        let second_text = second.to_string_lossy().to_string();
        let fallback_text = fallback.to_string_lossy().to_string();
        let first_rule_target = first.file_name().unwrap().to_string_lossy().to_string();
        let second_rule_target = second.file_name().unwrap().to_string_lossy().to_string();
        let fallback_rule_target = fallback.file_name().unwrap().to_string_lossy().to_string();
        let base = block_write_patchable_two_clause_config_blob(
            &first_rule_target,
            &fallback_rule_target,
            RULE_ID,
            SOURCE_RULE_ID,
            BASE_DIGEST,
        );

        let reserve = HookReserve::snapshot_profile_for_policies(&[base.as_slice()])
            .expect("construct rule-patch hook profile");
        let mut loader = Loader::load_with_hook_reserve(&empty_config_blob(), reserve)
            .expect("load eBPF rule-patch engine");
        let handle = std::sync::Arc::new(loader.reload_handle().expect("rule patch handle"));
        let caller_pid = handle
            .register_current_pid_alias(std::process::id() as i32)
            .expect("BPF-visible caller pid");
        let target_id = caller_pid as u32 + 3700;
        loader
            .bind_state(
                caller_pid,
                target_id,
                CapState {
                    scope_id: 1,
                    authority_mask: AUTH_REPLACE_SNAPSHOT | AUTH_PATCH_RULE,
                    target_mask: TARGET_SELF,
                    ..CapState::default()
                },
            )
            .expect("bind trusted rule-patch controller");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        let expected = handle
            .snapshot_expectation(target_id)
            .expect("initial expectation");
        handle
            .stage_policy_snapshot(caller_pid, target_id, SNAPSHOT_ID, expected, &base)
            .expect("stage patchable base snapshot");
        handle
            .commit_policy_snapshot(caller_pid, target_id, SNAPSHOT_ID, expected)
            .expect("commit patchable base snapshot");
        assert_eq!(
            handle
                .query_rule_patch(target_id, SNAPSHOT_ID, SOURCE_RULE_ID, 0)
                .expect("query base logical rule"),
            RulePatchStatus {
                snapshot_id: SNAPSHOT_ID,
                source_rule_id: SOURCE_RULE_ID,
                source_rule_slot: 0,
                revision: 0,
                rule_digest: BASE_DIGEST,
                state: RULE_PATCH_ACTIVE,
                rule_count: 2,
            }
        );

        let perform = |path: &str| match std::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .and_then(|mut file| file.write_all(b"x"))
        {
            Ok(()) => "allowed",
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => "blocked",
            Err(error) => panic!("write {path}: {error}"),
        };
        assert_eq!(perform(&first_text), "blocked");
        let base_event = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("base rule event");
        assert_eq!(base_event.source_rule_id, SOURCE_RULE_ID);
        assert_eq!(base_event.rule_revision, 0);
        assert_eq!(base_event.rule_digest, BASE_DIGEST);

        let edited_rule =
            block_write_patch_rule(&second_rule_target, RULE_ID, SOURCE_RULE_ID, 0, EDIT_DIGEST);
        let edited = handle
            .apply_rule_patch(
                caller_pid,
                target_id,
                1,
                SNAPSHOT_ID,
                0,
                BASE_DIGEST,
                SOURCE_RULE_ID,
                0,
                RULE_PATCH_ACTIVE,
                EDIT_DIGEST,
                rule_bytes(std::slice::from_ref(&edited_rule)),
            )
            .expect("atomically edit logical rule");
        assert_eq!(edited.status.revision, 1);
        assert_eq!(edited.status.rule_digest, EDIT_DIGEST);
        assert_eq!(perform(&first_text), "allowed");
        assert_eq!(perform(&fallback_text), "allowed");
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(150))
                .is_err(),
            "old target still matched after rule edit"
        );
        assert_eq!(perform(&second_text), "blocked");
        let edit_event = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("edited rule event");
        assert_eq!(edit_event.policy_snapshot_id, SNAPSHOT_ID);
        assert_eq!(edit_event.source_rule_id, SOURCE_RULE_ID);
        assert_eq!(edit_event.rule_revision, 1);
        assert_eq!(edit_event.rule_digest, EDIT_DIGEST);

        let stale = handle
            .apply_rule_patch(
                caller_pid,
                target_id,
                2,
                SNAPSHOT_ID,
                0,
                BASE_DIGEST,
                SOURCE_RULE_ID,
                0,
                RULE_PATCH_DELETED,
                0,
                &[],
            )
            .expect_err("stale edit must not change state");
        assert!(
            stale.to_string().contains("stale rule patch base"),
            "{stale}"
        );
        assert_eq!(perform(&second_text), "blocked");
        let _ = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("edited rule remains active after stale request");

        let deleted = handle
            .apply_rule_patch(
                caller_pid,
                target_id,
                3,
                SNAPSHOT_ID,
                1,
                EDIT_DIGEST,
                SOURCE_RULE_ID,
                0,
                RULE_PATCH_DELETED,
                0,
                &[],
            )
            .expect("atomically delete logical rule");
        assert_eq!(deleted.status.revision, 2);
        assert_eq!(deleted.status.state, RULE_PATCH_DELETED);
        assert_eq!(perform(&second_text), "allowed");
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(150))
                .is_err(),
            "deleted rule still matched"
        );

        let mut revision = 2u64;
        let mut digest = 0u64;
        for iteration in 0..1000u64 {
            let edit = iteration % 2 == 0;
            let next_digest = if edit { 0x1000 + iteration } else { 0 };
            let rule = edit.then(|| {
                block_write_patch_rule(&second_rule_target, RULE_ID, SOURCE_RULE_ID, 0, next_digest)
            });
            let bytes = rule
                .as_ref()
                .map(|rule| rule_bytes(std::slice::from_ref(rule)))
                .unwrap_or(&[]);
            let outcome = handle
                .apply_rule_patch(
                    caller_pid,
                    target_id,
                    10 + iteration,
                    SNAPSHOT_ID,
                    revision,
                    digest,
                    SOURCE_RULE_ID,
                    0,
                    if edit {
                        RULE_PATCH_ACTIVE
                    } else {
                        RULE_PATCH_DELETED
                    },
                    next_digest,
                    bytes,
                )
                .expect("repeated bounded rule patch");
            revision = outcome.status.revision;
            digest = outcome.status.rule_digest;
        }
        let active: HashMap<_, RulePatchKey, RulePatchBundle> =
            hash_map_from_fd(&handle.active_rule_patches_fd).expect("active patches");
        let staged: HashMap<_, StagedRulePatchKey, RulePatchBundle> =
            hash_map_from_fd(&handle.staged_rule_patches_fd).expect("staged patches");
        let masks: HashMap<_, SnapshotKey, RulePatchMask> =
            hash_map_from_fd(&handle.active_rule_patch_masks_fd).expect("patch masks");
        assert_eq!(
            active.iter().count(),
            1,
            "active patch map must stay bounded"
        );
        assert_eq!(staged.iter().count(), 0, "staged patch map must be cleaned");
        assert_eq!(
            masks.iter().count(),
            1,
            "one snapshot/domain patch mask expected"
        );

        // Exercise a two-clause logical rule while another thread repeatedly
        // reads the active HASH-map value. Every observation must be one whole
        // A bundle or one whole B bundle; a mixed pair would expose a torn
        // in-place update rather than an atomic map-value replacement.
        const MULTI_A_DIGEST: u64 = 0xaabb_0001;
        const MULTI_B_DIGEST: u64 = 0xaabb_0002;
        let reader_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader_observations = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let reader_failure = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
        let reader_handle = std::sync::Arc::clone(&handle);
        let reader_stop_flag = std::sync::Arc::clone(&reader_stop);
        let reader_observation_count = std::sync::Arc::clone(&reader_observations);
        let reader_failure_slot = std::sync::Arc::clone(&reader_failure);
        let patch_key = RulePatchKey {
            snapshot_id: SNAPSHOT_ID,
            domain_id: target_id,
            source_rule_slot: 0,
            _pad: 0,
        };
        let reader = std::thread::spawn(move || {
            while !reader_stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
                let patches: HashMap<_, RulePatchKey, RulePatchBundle> =
                    match hash_map_from_fd(&reader_handle.active_rule_patches_fd) {
                        Ok(map) => map,
                        Err(error) => {
                            *reader_failure_slot.lock().expect("reader failure lock") =
                                Some(format!("open active patch map: {error}"));
                            return;
                        }
                    };
                let Some(bundle) = map_get_optional(&patches, &patch_key, "read active bundle")
                    .expect("read active bundle")
                else {
                    continue;
                };
                if bundle.state != RULE_PATCH_ACTIVE || bundle.rule_count != 2 {
                    continue;
                }
                let target = |rule: &CRule| {
                    let len = rule
                        .target
                        .iter()
                        .position(|byte| *byte == 0)
                        .unwrap_or(rule.target.len());
                    String::from_utf8_lossy(&rule.target[..len]).into_owned()
                };
                let observed = (
                    bundle.rule_digest,
                    target(&bundle.rules[0]),
                    target(&bundle.rules[1]),
                    bundle.rules[0].source_rule_ordinal,
                    bundle.rules[1].source_rule_ordinal,
                );
                let whole_a = observed
                    == (
                        MULTI_A_DIGEST,
                        "multi-a-1".to_string(),
                        "multi-a-2".to_string(),
                        0,
                        1,
                    );
                let whole_b = observed
                    == (
                        MULTI_B_DIGEST,
                        "multi-b-1".to_string(),
                        "multi-b-2".to_string(),
                        0,
                        1,
                    );
                if !whole_a && !whole_b {
                    *reader_failure_slot.lock().expect("reader failure lock") =
                        Some(format!("observed torn multi-clause bundle: {observed:?}"));
                    return;
                }
                reader_observation_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        });
        for iteration in 0..250u64 {
            let (next_digest, first_target, second_target) = if iteration % 2 == 0 {
                (MULTI_A_DIGEST, "multi-a-1", "multi-a-2")
            } else {
                (MULTI_B_DIGEST, "multi-b-1", "multi-b-2")
            };
            let mut rules = [
                block_write_patch_rule(first_target, RULE_ID, SOURCE_RULE_ID, 0, next_digest),
                block_write_patch_rule(second_target, RULE_ID, SOURCE_RULE_ID, 0, next_digest),
            ];
            rules[1].source_rule_ordinal = 1;
            let outcome = handle
                .apply_rule_patch(
                    caller_pid,
                    target_id,
                    2_000 + iteration,
                    SNAPSHOT_ID,
                    revision,
                    digest,
                    SOURCE_RULE_ID,
                    0,
                    RULE_PATCH_ACTIVE,
                    next_digest,
                    rule_bytes(&rules),
                )
                .expect("replace multi-clause logical rule");
            revision = outcome.status.revision;
            digest = outcome.status.rule_digest;
        }
        reader_stop.store(true, std::sync::atomic::Ordering::Relaxed);
        reader.join().expect("join atomic bundle reader");
        assert!(
            reader_failure
                .lock()
                .expect("reader failure lock")
                .is_none(),
            "{}",
            reader_failure
                .lock()
                .expect("reader failure lock")
                .as_deref()
                .unwrap_or("unknown reader failure")
        );
        assert!(
            reader_observations.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "concurrent reader did not observe an active multi-clause bundle"
        );

        // A missing/corrupt active Bundle must fail back to the complete
        // immutable logical rule. Keep the mask set, remove only the Bundle,
        // and verify that both base lowerings remain enforced.
        let mut active: HashMap<_, RulePatchKey, RulePatchBundle> =
            hash_map_from_fd(&handle.active_rule_patches_fd).expect("active patches");
        active
            .remove(&patch_key)
            .expect("remove active Bundle for fail-safe probe");
        assert_eq!(perform(&first_text), "blocked");
        assert_eq!(perform(&fallback_text), "blocked");
        let _ = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("first base fallback event");
        let _ = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("second base fallback event");

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF, active BPF LSM, and a writable bpffs"]
    fn pinned_engine_rule_patch_survives_runtime_restart() {
        use std::io::Write;

        let _guard = live_bpf_test_guard_for_profile("minimal");
        let pin_root = std::path::PathBuf::from(format!(
            "/sys/fs/bpf/actplane/test-rule-patch-restart-{}",
            std::process::id()
        ));
        let pin_guard = PinnedRootTestGuard::install(pin_root.clone());

        const SNAPSHOT_ID: u64 = 51;
        const RULE_ID: u32 = 1701;
        const SOURCE_RULE_ID: u32 = 291;
        const UNTOUCHED_RULE_ID: u32 = 1702;
        const UNTOUCHED_SOURCE_RULE_ID: u32 = 292;
        const BASE_DIGEST: u64 = 0x5100_aabb;
        const EDIT_DIGEST: u64 = 0x5101_aabb;
        const RESTART_EDIT_DIGEST: u64 = 0x5102_aabb;
        const UNTOUCHED_DIGEST: u64 = 0x5200_aabb;

        let tmp = std::env::temp_dir().join(format!(
            "actplane-pinned-restart-smoke-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&tmp).expect("create pinned restart temp dir");
        let base_target = tmp.join("base.txt");
        let edited_target = tmp.join("edited.txt");
        let restart_edited_target = tmp.join("restart-edited.txt");
        let untouched_target = tmp.join("untouched.txt");
        for path in [
            &base_target,
            &edited_target,
            &restart_edited_target,
            &untouched_target,
        ] {
            std::fs::write(path, b"").expect("pre-create pinned restart target");
        }
        let base_text = base_target.to_string_lossy().to_string();
        let edited_text = edited_target.to_string_lossy().to_string();
        let restart_edited_text = restart_edited_target.to_string_lossy().to_string();
        let untouched_text = untouched_target.to_string_lossy().to_string();

        let mut base_config = boxed_config_zeroed();
        base_config.n_rules = 2;
        base_config.rules[0] = block_write_patch_rule(
            base_target.file_name().unwrap().to_string_lossy().as_ref(),
            RULE_ID,
            SOURCE_RULE_ID,
            0,
            BASE_DIGEST,
        );
        base_config.rules[1] = block_write_patch_rule(
            untouched_target
                .file_name()
                .unwrap()
                .to_string_lossy()
                .as_ref(),
            UNTOUCHED_RULE_ID,
            UNTOUCHED_SOURCE_RULE_ID,
            1,
            UNTOUCHED_DIGEST,
        );
        let base = config_blob(&base_config);

        let perform = |path: &str| match std::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .and_then(|mut file| file.write_all(b"x"))
        {
            Ok(()) => "allowed",
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => "blocked",
            Err(error) => panic!("write {path}: {error}"),
        };

        let engine = PinnedEngine::open_or_install_singleton_for_policies(&[base.as_slice()])
            .expect("install isolated pinned engine");
        let runtime_lock = engine.try_lock_runtime().expect("lock first runtime");
        let handle = engine.reload_handle().expect("first pinned reload handle");
        let caller_pid = handle
            .register_current_pid_alias(std::process::id() as i32)
            .expect("BPF-visible caller pid before restart");
        let target_id = caller_pid as u32 + 4700;
        engine
            .bind_state(
                caller_pid,
                target_id,
                CapState {
                    scope_id: 1,
                    authority_mask: AUTH_REPLACE_SNAPSHOT | AUTH_PATCH_RULE,
                    target_mask: TARGET_SELF,
                    ..CapState::default()
                },
            )
            .expect("bind trusted pinned controller");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            engine.run(&run_stop, |violation| {
                let _ = tx.send(violation);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        let expected = handle
            .snapshot_expectation(target_id)
            .expect("initial pinned snapshot expectation");
        handle
            .stage_policy_snapshot(caller_pid, target_id, SNAPSHOT_ID, expected, &base)
            .expect("stage pinned base snapshot");
        let active_before_restart = handle
            .commit_policy_snapshot(caller_pid, target_id, SNAPSHOT_ID, expected)
            .expect("activate pinned base snapshot");
        assert_eq!(perform(&base_text), "blocked");
        let base_event = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("base event before restart");
        assert_eq!(base_event.source_rule_id, SOURCE_RULE_ID);
        assert_eq!(base_event.rule_revision, 0);
        assert_eq!(base_event.rule_digest, BASE_DIGEST);
        assert_eq!(perform(&untouched_text), "blocked");
        let untouched_event = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("untouched event before restart");
        assert_eq!(untouched_event.source_rule_id, UNTOUCHED_SOURCE_RULE_ID);
        assert_eq!(untouched_event.rule_revision, 0);
        assert_eq!(untouched_event.rule_digest, UNTOUCHED_DIGEST);

        let edited_rule = block_write_patch_rule(
            edited_target
                .file_name()
                .unwrap()
                .to_string_lossy()
                .as_ref(),
            RULE_ID,
            SOURCE_RULE_ID,
            0,
            EDIT_DIGEST,
        );
        let edited = handle
            .apply_rule_patch(
                caller_pid,
                target_id,
                5101,
                SNAPSHOT_ID,
                0,
                BASE_DIGEST,
                SOURCE_RULE_ID,
                0,
                RULE_PATCH_ACTIVE,
                EDIT_DIGEST,
                rule_bytes(std::slice::from_ref(&edited_rule)),
            )
            .expect("edit pinned rule before restart");
        assert_eq!(edited.status.revision, 1);
        assert_eq!(perform(&base_text), "allowed");
        assert_eq!(perform(&edited_text), "blocked");
        let edited_event = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("edited event before restart");
        assert_eq!(edited_event.rule_revision, 1);
        assert_eq!(edited_event.rule_digest, EDIT_DIGEST);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join first pinned runtime")
            .expect("drain first pinned runtime");
        drop(handle);
        drop(runtime_lock);
        assert!(
            pin_root.join("maps/te_active_rule_patches").exists(),
            "runtime stop must leave pinned rule patch state present"
        );
        assert!(
            pin_root.join("links/enforce_file_permission").exists(),
            "runtime stop must leave pinned LSM links present"
        );

        let restart_started = std::time::Instant::now();
        let restarted = PinnedEngine::open_or_install_singleton_for_policies(&[base.as_slice()])
            .expect("reopen pinned engine without reinstalling snapshot");
        let restarted_runtime_lock = restarted
            .try_lock_runtime()
            .expect("lock restarted runtime");
        let restarted_handle = restarted
            .reload_handle()
            .expect("restarted pinned reload handle");
        let restarted_caller_pid = restarted_handle
            .register_current_pid_alias(std::process::id() as i32)
            .expect("BPF-visible caller pid after restart");
        assert_eq!(restarted_caller_pid, caller_pid);
        assert_eq!(
            restarted_handle
                .query_policy_activation(target_id)
                .expect("query active snapshot after restart"),
            Some(active_before_restart),
            "runtime restart must not replace or recommit the active snapshot"
        );
        assert_eq!(
            restarted_handle
                .query_rule_patch(target_id, SNAPSHOT_ID, SOURCE_RULE_ID, 0)
                .expect("query edited rule after restart"),
            RulePatchStatus {
                snapshot_id: SNAPSHOT_ID,
                source_rule_id: SOURCE_RULE_ID,
                source_rule_slot: 0,
                revision: 1,
                rule_digest: EDIT_DIGEST,
                state: RULE_PATCH_ACTIVE,
                rule_count: 1,
            }
        );
        assert_eq!(
            restarted_handle
                .query_rule_patch(target_id, SNAPSHOT_ID, UNTOUCHED_SOURCE_RULE_ID, 1)
                .expect("query untouched rule after restart"),
            RulePatchStatus {
                snapshot_id: SNAPSHOT_ID,
                source_rule_id: UNTOUCHED_SOURCE_RULE_ID,
                source_rule_slot: 1,
                revision: 0,
                rule_digest: UNTOUCHED_DIGEST,
                state: RULE_PATCH_ACTIVE,
                rule_count: 1,
            }
        );
        let restart_readback = restart_started.elapsed();

        let restarted_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (restarted_tx, restarted_rx) = std::sync::mpsc::channel();
        let restarted_run_stop = std::sync::Arc::clone(&restarted_stop);
        let restarted_run_thread = std::thread::spawn(move || {
            restarted.run(&restarted_run_stop, |violation| {
                let _ = restarted_tx.send(violation);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        assert_eq!(perform(&base_text), "allowed");
        assert_eq!(perform(&edited_text), "blocked");
        let persisted_event = restarted_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("persisted edit event after restart");
        assert_eq!(persisted_event.source_rule_id, SOURCE_RULE_ID);
        assert_eq!(persisted_event.rule_revision, 1);
        assert_eq!(persisted_event.rule_digest, EDIT_DIGEST);
        assert_eq!(perform(&untouched_text), "blocked");
        let persisted_untouched_event = restarted_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("untouched event after restart");
        assert_eq!(
            persisted_untouched_event.source_rule_id,
            UNTOUCHED_SOURCE_RULE_ID
        );
        assert_eq!(persisted_untouched_event.rule_revision, 0);
        assert_eq!(persisted_untouched_event.rule_digest, UNTOUCHED_DIGEST);

        let delete_started = std::time::Instant::now();
        let deleted = restarted_handle
            .apply_rule_patch(
                restarted_caller_pid,
                target_id,
                5102,
                SNAPSHOT_ID,
                1,
                EDIT_DIGEST,
                SOURCE_RULE_ID,
                0,
                RULE_PATCH_DELETED,
                0,
                &[],
            )
            .expect("delete pinned rule after restart");
        let delete_total = delete_started.elapsed();
        assert_eq!(deleted.status.revision, 2);
        assert_eq!(deleted.status.state, RULE_PATCH_DELETED);
        assert_eq!(perform(&edited_text), "allowed");
        assert_eq!(perform(&untouched_text), "blocked");
        let untouched_after_delete = restarted_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("untouched event after delete");
        assert_eq!(
            untouched_after_delete.source_rule_id,
            UNTOUCHED_SOURCE_RULE_ID
        );

        let restart_edited_rule = block_write_patch_rule(
            restart_edited_target
                .file_name()
                .unwrap()
                .to_string_lossy()
                .as_ref(),
            RULE_ID,
            SOURCE_RULE_ID,
            0,
            RESTART_EDIT_DIGEST,
        );
        let edit_started = std::time::Instant::now();
        let restarted_edit = restarted_handle
            .apply_rule_patch(
                restarted_caller_pid,
                target_id,
                5103,
                SNAPSHOT_ID,
                2,
                0,
                SOURCE_RULE_ID,
                0,
                RULE_PATCH_ACTIVE,
                RESTART_EDIT_DIGEST,
                rule_bytes(std::slice::from_ref(&restart_edited_rule)),
            )
            .expect("edit deleted pinned rule after restart");
        let edit_total = edit_started.elapsed();
        assert_eq!(restarted_edit.status.revision, 3);
        assert_eq!(perform(&restart_edited_text), "blocked");
        let restart_edit_event = restarted_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("restarted edit event");
        assert_eq!(restart_edit_event.source_rule_id, SOURCE_RULE_ID);
        assert_eq!(restart_edit_event.rule_revision, 3);
        assert_eq!(restart_edit_event.rule_digest, RESTART_EDIT_DIGEST);
        assert_eq!(
            restarted_handle
                .query_policy_activation(target_id)
                .expect("query snapshot after post-restart patches"),
            Some(active_before_restart),
            "post-restart DELETE/EDIT must not replace the snapshot"
        );
        eprintln!(
            "pinned_restart_acceptance snapshot_id={} epoch={} reopen_readback_ms={:.3} delete_activate_ms={:.3} delete_readback_ms={:.3} delete_total_ms={:.3} edit_activate_ms={:.3} edit_readback_ms={:.3} edit_total_ms={:.3}",
            active_before_restart.snapshot_id,
            active_before_restart.epoch,
            restart_readback.as_secs_f64() * 1000.0,
            deleted.activate.as_secs_f64() * 1000.0,
            deleted.readback.as_secs_f64() * 1000.0,
            delete_total.as_secs_f64() * 1000.0,
            restarted_edit.activate.as_secs_f64() * 1000.0,
            restarted_edit.readback.as_secs_f64() * 1000.0,
            edit_total.as_secs_f64() * 1000.0,
        );

        restarted_stop.store(true, std::sync::atomic::Ordering::Relaxed);
        restarted_run_thread
            .join()
            .expect("join restarted pinned runtime")
            .expect("drain restarted pinned runtime");
        drop(restarted_handle);
        drop(restarted_runtime_lock);
        pin_guard.cleanup().expect("remove isolated pinned root");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF, active BPF LSM, and loads live eBPF programs"]
    fn atomic_rule_patch_cross_operation_live_smoke() {
        use std::io::{ErrorKind, Write};
        use std::net::TcpStream;

        let _guard = live_bpf_test_guard_for_profile("minimal");
        const SNAPSHOT_ID: u64 = 1;
        const RULE_ID: u32 = 801;
        const SOURCE_RULE_ID: u32 = 181;
        const BASE_DIGEST: u64 = 0x8100;

        let tmp = Path::new("/var/tmp").join(format!(
            "actplane-rule-patch-ops-smoke-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&tmp).expect("create patch operation temp dir");
        let read_target = tmp.join("read-target");
        let write_target = tmp.join("write-target");
        let prefix_root = tmp.join("prefix-root");
        let prefix_nested = prefix_root.join("nested");
        let prefix_target = prefix_nested.join("write-target");
        let unlink_target = tmp.join("unlink-target");
        let rmdir_target = tmp.join("rmdir-target");
        let unaffected = tmp.join("unaffected");
        let unaffected_dir = tmp.join("unaffected-dir");
        let exec_target = tmp.join("ap-patch-exec");
        std::fs::write(&read_target, b"read").expect("create read target");
        std::fs::write(&write_target, b"write").expect("create write target");
        std::fs::create_dir_all(&prefix_nested).expect("create nested prefix target dir");
        std::fs::write(&prefix_target, b"prefix-write").expect("create nested prefix target");
        std::fs::write(&unlink_target, b"unlink").expect("create unlink target");
        std::fs::create_dir(&rmdir_target).expect("create rmdir target");
        std::fs::write(&unaffected, b"unaffected").expect("create unaffected target");
        std::fs::create_dir(&unaffected_dir).expect("create unaffected dir");
        std::fs::copy("/bin/true", &exec_target).expect("create exec target");

        let base = block_write_patchable_config_blob(
            "__actplane_patch_base_never__",
            RULE_ID,
            SOURCE_RULE_ID,
            BASE_DIGEST,
        );
        let reserve_all_ops = all_patchable_ops_config_blob();
        let reserve = HookReserve::snapshot_profile_for_policies(&[
            base.as_slice(),
            reserve_all_ops.as_slice(),
        ])
        .expect("construct all-operation rule-patch hook profile");
        let mut loader = Loader::load_with_hook_reserve(&empty_config_blob(), reserve)
            .expect("load all-operation rule-patch engine");
        let handle = loader.reload_handle().expect("rule patch handle");
        let caller_pid = handle
            .register_current_pid_alias(std::process::id() as i32)
            .expect("BPF-visible caller pid");
        let target_id = caller_pid as u32 + 3800;
        loader
            .bind_state(
                caller_pid,
                target_id,
                CapState {
                    scope_id: 1,
                    authority_mask: AUTH_REPLACE_SNAPSHOT | AUTH_PATCH_RULE,
                    target_mask: TARGET_SELF,
                    ..CapState::default()
                },
            )
            .expect("bind trusted all-operation rule-patch controller");
        let expected = handle
            .snapshot_expectation(target_id)
            .expect("initial expectation");
        handle
            .stage_policy_snapshot(caller_pid, target_id, SNAPSHOT_ID, expected, &base)
            .expect("stage patchable base snapshot");
        handle
            .commit_policy_snapshot(caller_pid, target_id, SNAPSHOT_ID, expected)
            .expect("commit patchable base snapshot");

        let mut revision = 0u64;
        let mut digest = BASE_DIGEST;
        let mut patch = |op: u8, target: &str, ipv4: u32, next_digest: u64| {
            let mut rule = patch_rule(op, target, ipv4, RULE_ID, SOURCE_RULE_ID, 0, next_digest);
            if target.ends_with('/') {
                rule.m = M_PREFIX;
            }
            let outcome = handle
                .apply_rule_patch(
                    caller_pid,
                    target_id,
                    100 + revision,
                    SNAPSHOT_ID,
                    revision,
                    digest,
                    SOURCE_RULE_ID,
                    0,
                    RULE_PATCH_ACTIVE,
                    next_digest,
                    rule_bytes(std::slice::from_ref(&rule)),
                )
                .expect("apply cross-operation rule patch");
            revision = outcome.status.revision;
            digest = outcome.status.rule_digest;
        };

        patch(
            OP_EXEC,
            exec_target.file_name().unwrap().to_string_lossy().as_ref(),
            0,
            0x8101,
        );
        let exec_error = std::process::Command::new(&exec_target)
            .status()
            .expect_err("patched exec target must be blocked");
        assert_eq!(exec_error.kind(), ErrorKind::PermissionDenied);
        assert!(std::process::Command::new("/bin/true")
            .status()
            .expect("unaffected exec")
            .success());

        patch(OP_OPEN, read_target.to_string_lossy().as_ref(), 0, 0x8102);
        assert_eq!(
            std::fs::read_to_string(&read_target)
                .expect_err("patched read target must be blocked")
                .raw_os_error(),
            Some(libc::EPERM)
        );
        assert_eq!(
            std::fs::read_to_string(&unaffected).expect("unaffected read"),
            "unaffected"
        );

        patch(OP_WRITE, write_target.to_string_lossy().as_ref(), 0, 0x8103);
        assert_eq!(
            std::fs::OpenOptions::new()
                .append(true)
                .open(&write_target)
                .expect_err("patched write target must be blocked")
                .raw_os_error(),
            Some(libc::EPERM)
        );
        let replacement = tmp.join("atomic-replacement");
        std::fs::write(&replacement, b"replacement").expect("create atomic replacement");
        assert_eq!(
            std::fs::rename(&replacement, &write_target)
                .expect_err("patched write target must reject atomic replace")
                .raw_os_error(),
            Some(libc::EPERM)
        );
        assert_eq!(
            std::fs::read_to_string(&write_target).expect("read protected write target"),
            "write"
        );
        std::fs::OpenOptions::new()
            .append(true)
            .open(&unaffected)
            .and_then(|mut file| file.write_all(b"-write"))
            .expect("unaffected write");

        let prefix_pattern = format!("{}/", prefix_root.display());
        patch(OP_WRITE, &prefix_pattern, 0, 0x81031);
        assert_eq!(
            std::fs::OpenOptions::new()
                .append(true)
                .open(&prefix_target)
                .expect_err("patched write prefix must block nested append")
                .raw_os_error(),
            Some(libc::EPERM)
        );
        let prefix_replacement = tmp.join("nested-prefix-atomic-replacement");
        std::fs::write(&prefix_replacement, b"prefix-replacement")
            .expect("create nested prefix atomic replacement");
        assert_eq!(
            std::fs::rename(&prefix_replacement, &prefix_target)
                .expect_err("patched write prefix must reject nested atomic replace")
                .raw_os_error(),
            Some(libc::EPERM)
        );
        assert_eq!(
            std::fs::read_to_string(&prefix_target).expect("read nested protected target"),
            "prefix-write"
        );

        patch(
            OP_UNLINK,
            unlink_target.to_string_lossy().as_ref(),
            0,
            0x8104,
        );
        let replacement = tmp.join("atomic-replacement-after-edit");
        std::fs::write(&replacement, b"replacement-after-edit")
            .expect("create replacement after rule edit");
        std::fs::rename(&replacement, &write_target)
            .expect("single-rule edit must release the old atomic-replace target");
        assert_eq!(
            std::fs::read_to_string(&write_target).expect("read replaced target after edit"),
            "replacement-after-edit"
        );
        assert_eq!(
            std::fs::remove_file(&unlink_target)
                .expect_err("patched unlink target must be blocked")
                .raw_os_error(),
            Some(libc::EPERM)
        );
        let disposable = tmp.join("unaffected-unlink");
        std::fs::write(&disposable, b"remove").expect("create unaffected unlink target");
        std::fs::remove_file(&disposable).expect("unaffected unlink");

        patch(
            OP_UNLINK,
            rmdir_target.to_string_lossy().as_ref(),
            0,
            0x8105,
        );
        assert_eq!(
            std::fs::remove_dir(&rmdir_target)
                .expect_err("patched rmdir target must be blocked")
                .raw_os_error(),
            Some(libc::EPERM)
        );
        std::fs::remove_dir(&unaffected_dir).expect("unaffected rmdir");

        let loopback_2 = 127u32 | (2u32 << 24);
        patch(OP_CONNECT, "", loopback_2, 0x8106);
        assert_eq!(
            TcpStream::connect(("127.0.0.2", 9))
                .expect_err("patched connect target must be blocked")
                .kind(),
            ErrorKind::PermissionDenied
        );
        assert_ne!(
            TcpStream::connect(("127.0.0.1", 9))
                .expect_err("closed unaffected endpoint")
                .kind(),
            ErrorKind::PermissionDenied
        );

        let deleted = handle
            .apply_rule_patch(
                caller_pid,
                target_id,
                100 + revision,
                SNAPSHOT_ID,
                revision,
                digest,
                SOURCE_RULE_ID,
                0,
                RULE_PATCH_DELETED,
                0,
                &[],
            )
            .expect("delete final cross-operation patch");
        assert_eq!(deleted.status.state, RULE_PATCH_DELETED);
        assert_ne!(
            TcpStream::connect(("127.0.0.2", 9))
                .expect_err("closed endpoint after delete")
                .kind(),
            ErrorKind::PermissionDenied
        );
        drop(loader);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF, active BPF LSM, and records live performance"]
    fn rule_patch_vs_snapshot_live_benchmark() {
        let _guard = live_bpf_test_guard_for_profile("minimal");
        const WARMUP: usize = 5;
        const SAMPLES: usize = 100;
        const DIGEST_A: u64 = 0xa100;
        const DIGEST_B: u64 = 0xb200;
        let caller_namespace_pid = std::process::id() as i32;

        for (case_index, rule_count) in [1usize, 16, 64, 120].into_iter().enumerate() {
            let policy_a = rule_patch_benchmark_config_blob(rule_count, "bench-a", DIGEST_A);
            let policy_b = rule_patch_benchmark_config_blob(rule_count, "bench-b", DIGEST_B);
            let reserve = HookReserve::snapshot_profile_for_policies(&[
                policy_a.as_slice(),
                policy_b.as_slice(),
            ])
            .expect("construct benchmark hook profile");
            let mut loader = Loader::load_with_hook_reserve(&empty_config_blob(), reserve)
                .expect("load benchmark engine");
            let handle = loader.reload_handle().expect("benchmark handle");
            let caller_pid = handle
                .register_current_pid_alias(caller_namespace_pid)
                .expect("BPF-visible benchmark pid");
            let target_id = caller_pid as u32 + 6000 + case_index as u32;
            loader
                .bind_state(
                    caller_pid,
                    target_id,
                    CapState {
                        scope_id: 1,
                        authority_mask: AUTH_REPLACE_SNAPSHOT | AUTH_PATCH_RULE,
                        target_mask: TARGET_SELF,
                        ..CapState::default()
                    },
                )
                .expect("bind benchmark controller");

            let mut full_total = Vec::with_capacity(SAMPLES);
            let mut full_activate = Vec::with_capacity(SAMPLES);
            let mut full_readback = Vec::with_capacity(SAMPLES);
            let mut previous_snapshot: Option<(u64, usize)> = None;
            for iteration in 0..(WARMUP + SAMPLES) {
                let snapshot_id = 1 + iteration as u64;
                let blob = if iteration % 2 == 0 {
                    &policy_b
                } else {
                    &policy_a
                };
                let expected = handle
                    .snapshot_expectation(target_id)
                    .expect("full-path expectation");
                let total_started = std::time::Instant::now();
                handle
                    .stage_policy_snapshot(caller_pid, target_id, snapshot_id, expected, blob)
                    .expect("benchmark full snapshot stage");
                let activate_started = std::time::Instant::now();
                handle
                    .commit_policy_snapshot(caller_pid, target_id, snapshot_id, expected)
                    .expect("benchmark full snapshot commit");
                let activate_elapsed = activate_started.elapsed();
                let readback_started = std::time::Instant::now();
                assert_eq!(
                    handle
                        .query_policy_activation(target_id)
                        .expect("benchmark full snapshot readback")
                        .expect("active benchmark snapshot")
                        .snapshot_id,
                    snapshot_id
                );
                let readback_elapsed = readback_started.elapsed();
                let total_elapsed = total_started.elapsed();
                if iteration >= WARMUP {
                    full_total.push(total_elapsed);
                    full_activate.push(activate_elapsed);
                    full_readback.push(readback_elapsed);
                }

                // The production path intentionally retains immutable snapshot
                // entries. This benchmark removes only the now-inactive prior
                // snapshot after readback so 105 repeated measurements do not
                // measure capacity exhaustion. No hook probes run concurrently.
                if let Some((old_snapshot, old_rule_count)) = previous_snapshot.take() {
                    let mut rules: HashMap<_, SnapshotEntryKey, CRule> =
                        hash_map_from_fd(&handle.snapshot_rules_fd).expect("snapshot rules");
                    for index in 0..old_rule_count {
                        rules
                            .remove(&SnapshotEntryKey {
                                snapshot_id: old_snapshot,
                                domain_id: target_id,
                                index: index as u32,
                            })
                            .expect("remove inactive benchmark rule");
                    }
                    let mut staged: HashMap<_, SnapshotKey, SnapshotDescriptor> =
                        hash_map_from_fd(&handle.staged_snapshots_fd).expect("staged snapshots");
                    let _ = staged.remove(&SnapshotKey {
                        snapshot_id: old_snapshot,
                        domain_id: target_id,
                        _pad: 0,
                    });
                }
                previous_snapshot = Some((snapshot_id, rule_count));
            }

            let active_snapshot_id = (WARMUP + SAMPLES) as u64;
            let mut revision = 0u64;
            let mut digest = if (WARMUP + SAMPLES - 1) % 2 == 0 {
                DIGEST_B
            } else {
                DIGEST_A
            };
            let mut patch_total = Vec::with_capacity(SAMPLES);
            let mut patch_activate = Vec::with_capacity(SAMPLES);
            let mut patch_readback = Vec::with_capacity(SAMPLES);
            for iteration in 0..(WARMUP + SAMPLES) {
                let to_b = digest != DIGEST_B;
                let next_digest = if to_b { DIGEST_B } else { DIGEST_A };
                let next_target = if to_b { "bench-b" } else { "bench-a" };
                let rule = block_write_patch_rule(next_target, 1000, 1, 0, next_digest);
                let total_started = std::time::Instant::now();
                let applied = handle
                    .apply_rule_patch(
                        caller_pid,
                        target_id,
                        10_000 + iteration as u64,
                        active_snapshot_id,
                        revision,
                        digest,
                        1,
                        0,
                        RULE_PATCH_ACTIVE,
                        next_digest,
                        rule_bytes(std::slice::from_ref(&rule)),
                    )
                    .expect("benchmark single-rule patch");
                let total_elapsed = total_started.elapsed();
                revision = applied.status.revision;
                digest = applied.status.rule_digest;
                if iteration >= WARMUP {
                    patch_total.push(total_elapsed);
                    patch_activate.push(applied.activate);
                    patch_readback.push(applied.readback);
                }
            }

            let full_p50 = percentile_ms(&full_total, 50);
            let full_p95 = percentile_ms(&full_total, 95);
            let patch_p50 = percentile_ms(&patch_total, 50);
            let patch_p95 = percentile_ms(&patch_total, 95);
            let reduction = (1.0 - patch_p95 / full_p95) * 100.0;
            let active_write_bytes = std::mem::size_of::<RulePatchBundle>();
            let full_write_bytes = rule_count * std::mem::size_of::<CRule>();
            let write_reduction = if full_write_bytes == 0 {
                0.0
            } else {
                (1.0 - active_write_bytes as f64 / full_write_bytes as f64) * 100.0
            };
            println!(
                "ACTPLANE_RULE_PATCH_BENCH rule_count={rule_count} warmup={WARMUP} samples={SAMPLES} \
                 full_p50_ms={full_p50:.6} full_p95_ms={full_p95:.6} \
                 full_activate_p95_ms={:.6} full_readback_p95_ms={:.6} \
                 patch_p50_ms={patch_p50:.6} patch_p95_ms={patch_p95:.6} \
                 patch_activate_p95_ms={:.6} patch_readback_p95_ms={:.6} \
                 p95_reduction_percent={reduction:.3} p50_absolute_saving_ms={:.6} \
                 full_active_rule_bytes={full_write_bytes} patch_active_bundle_bytes={active_write_bytes} \
                 active_write_reduction_percent={write_reduction:.3} transient_patch_stage_bytes={active_write_bytes}",
                percentile_ms(&full_activate, 95),
                percentile_ms(&full_readback, 95),
                percentile_ms(&patch_activate, 95),
                percentile_ms(&patch_readback, 95),
                full_p50 - patch_p50,
            );
            if rule_count >= 64 {
                assert!(
                    patch_p95 <= full_p95 * 0.5,
                    "{rule_count} rules: patch p95 {patch_p95:.3} ms, full p95 {full_p95:.3} ms"
                );
            }
            assert!(
                percentile_ms(&patch_activate, 95) <= 2.0,
                "patch activation p95 exceeds 2 ms"
            );
            assert!(
                percentile_ms(&patch_readback, 95) <= 2.0,
                "patch readback p95 exceeds 2 ms"
            );
            if rule_count == 120 {
                assert!(
                    write_reduction >= 90.0,
                    "active policy map writes reduced only {write_reduction:.1}%"
                );
            }
            drop(loader);
        }
    }

    #[test]
    #[ignore = "requires root/CAP_BPF, active BPF LSM, and records live hook performance"]
    fn rule_patch_hook_no_hit_regression_benchmark() {
        let _guard = live_bpf_test_guard_for_profile("minimal");
        const SNAPSHOT_ID: u64 = 1;
        const RULE_COUNT: usize = 120;
        const ROUNDS: usize = 5;
        const WARMUP: usize = 1_000;
        const SAMPLES_PER_ROUND: usize = 5_000;
        const BASE_DIGEST: u64 = 0xc100;
        const PATCH_DIGEST: u64 = 0xc200;

        let tmp = std::env::temp_dir().join(format!(
            "actplane-rule-patch-hook-bench-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&tmp).expect("create hook benchmark temp dir");
        let probe = tmp.join("probe");
        std::fs::write(&probe, b"probe").expect("create hook benchmark probe");
        let policy = rule_patch_hook_benchmark_config_blob(
            RULE_COUNT,
            "/tmp/__actplane_hook_base_never",
            BASE_DIGEST,
        );
        let reserve = HookReserve::snapshot_profile_for_policies(&[policy.as_slice()])
            .expect("construct hook benchmark profile");
        let mut loader = Loader::load_with_hook_reserve(&empty_config_blob(), reserve)
            .expect("load hook benchmark engine");
        let handle = loader.reload_handle().expect("hook benchmark handle");
        let caller_pid = handle
            .register_current_pid_alias(std::process::id() as i32)
            .expect("BPF-visible hook benchmark pid");
        let target_id = caller_pid as u32 + 6900;
        loader
            .bind_state(
                caller_pid,
                target_id,
                CapState {
                    scope_id: 1,
                    authority_mask: AUTH_REPLACE_SNAPSHOT | AUTH_PATCH_RULE,
                    target_mask: TARGET_SELF,
                    ..CapState::default()
                },
            )
            .expect("bind hook benchmark controller");
        let expected = handle
            .snapshot_expectation(target_id)
            .expect("hook benchmark expectation");
        handle
            .stage_policy_snapshot(caller_pid, target_id, SNAPSHOT_ID, expected, &policy)
            .expect("stage hook benchmark snapshot");
        handle
            .commit_policy_snapshot(caller_pid, target_id, SNAPSHOT_ID, expected)
            .expect("commit hook benchmark snapshot");

        let measure = |samples: &mut Vec<std::time::Duration>| {
            for iteration in 0..(WARMUP + SAMPLES_PER_ROUND) {
                let started = std::time::Instant::now();
                let file = std::fs::File::open(&probe).expect("open hook benchmark probe");
                let elapsed = started.elapsed();
                drop(file);
                if iteration >= WARMUP {
                    samples.push(elapsed);
                }
            }
        };
        let patch_key = RulePatchKey {
            snapshot_id: SNAPSHOT_ID,
            domain_id: target_id,
            source_rule_slot: 0,
            _pad: 0,
        };
        let mask_key = SnapshotKey {
            snapshot_id: SNAPSHOT_ID,
            domain_id: target_id,
            _pad: 0,
        };
        let patched_rule = patch_rule(
            OP_OPEN,
            "/tmp/__actplane_hook_patch_never",
            0,
            1200,
            1,
            0,
            PATCH_DIGEST,
        );
        let mut no_patch_samples = Vec::with_capacity(ROUNDS * SAMPLES_PER_ROUND);
        let mut one_patch_samples = Vec::with_capacity(ROUNDS * SAMPLES_PER_ROUND);
        let activate_patch = |round: usize| {
            handle
                .apply_rule_patch(
                    caller_pid,
                    target_id,
                    30_000 + round as u64,
                    SNAPSHOT_ID,
                    0,
                    BASE_DIGEST,
                    1,
                    0,
                    RULE_PATCH_ACTIVE,
                    PATCH_DIGEST,
                    rule_bytes(std::slice::from_ref(&patched_rule)),
                )
                .expect("activate hook benchmark patch");
        };
        let reset_patch = || {
            // Test-only reset to the immutable base so each round remains a
            // paired no-patch/one-patch comparison. Production never removes
            // these values except by replacing the complete snapshot.
            let mut patches: HashMap<_, RulePatchKey, RulePatchBundle> =
                hash_map_from_fd(&handle.active_rule_patches_fd).expect("active patch map");
            patches
                .remove(&patch_key)
                .expect("remove benchmark-only active patch");
            let mut masks: HashMap<_, SnapshotKey, RulePatchMask> =
                hash_map_from_fd(&handle.active_rule_patch_masks_fd).expect("patch mask map");
            masks
                .remove(&mask_key)
                .expect("remove benchmark-only patch mask");
        };
        let mut round_p95 = Vec::with_capacity(ROUNDS);
        for round in 0..ROUNDS {
            let mut no_patch_round = Vec::with_capacity(SAMPLES_PER_ROUND);
            let mut one_patch_round = Vec::with_capacity(SAMPLES_PER_ROUND);
            if round % 2 == 0 {
                measure(&mut no_patch_round);
                activate_patch(round);
                measure(&mut one_patch_round);
                reset_patch();
            } else {
                activate_patch(round);
                measure(&mut one_patch_round);
                reset_patch();
                measure(&mut no_patch_round);
            }
            round_p95.push((
                percentile_ns(&no_patch_round, 95),
                percentile_ns(&one_patch_round, 95),
            ));
            no_patch_samples.extend(no_patch_round);
            one_patch_samples.extend(one_patch_round);
        }

        let no_patch_p50 = percentile_ns(&no_patch_samples, 50);
        let no_patch_p95 = percentile_ns(&no_patch_samples, 95);
        let one_patch_p50 = percentile_ns(&one_patch_samples, 50);
        let one_patch_p95 = percentile_ns(&one_patch_samples, 95);
        let p95_regression = (one_patch_p95 as f64 / no_patch_p95 as f64 - 1.0) * 100.0;
        let mut paired_p95_regressions = round_p95
            .iter()
            .map(|(no_patch, one_patch)| (*one_patch as f64 / *no_patch as f64 - 1.0) * 100.0)
            .collect::<Vec<_>>();
        paired_p95_regressions.sort_by(f64::total_cmp);
        let paired_p95_regression_median = paired_p95_regressions[ROUNDS / 2];
        println!(
            "ACTPLANE_RULE_PATCH_HOOK_BENCH rule_count={RULE_COUNT} rounds={ROUNDS} \
             samples={} no_patch_p50_ns={no_patch_p50} no_patch_p95_ns={no_patch_p95} \
             one_patch_p50_ns={one_patch_p50} one_patch_p95_ns={one_patch_p95} \
             one_patch_p95_regression_percent={p95_regression:.3} round_p95_ns={round_p95:?} \
             paired_p95_regression_percent={paired_p95_regressions:?} \
             paired_p95_regression_median_percent={paired_p95_regression_median:.3}",
            no_patch_samples.len(),
        );
        assert!(
            paired_p95_regression_median <= 10.0,
            "one active patch regressed paired no-hit hook p95 by a median of \
             {paired_p95_regression_median:.2}%"
        );
        drop(loader);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF, active BPF LSM, and loads live eBPF programs"]
    fn immutable_snapshot_open_and_unlink_are_distinct_live_smoke() {
        use std::io::{Read, Write};

        let _guard = live_bpf_test_guard_for_profile("minimal");
        let tmp = std::env::temp_dir().join(format!(
            "actplane-snapshot-file-smoke-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let read_blocked = tmp.join("read-blocked");
        let unlink_blocked = tmp.join("unlink-blocked");
        let unaffected = tmp.join("unaffected");
        std::fs::write(&read_blocked, b"secret").expect("create read target");
        std::fs::write(&unlink_blocked, b"keep").expect("create unlink target");
        std::fs::write(&unaffected, b"normal").expect("create unaffected target");
        let read_text = read_blocked.to_string_lossy().to_string();
        let unlink_text = unlink_blocked.to_string_lossy().to_string();

        let policy = block_open_unlink_config_blob(&read_text, 301, &unlink_text, 302);
        let reserve = HookReserve::snapshot_profile_for_policies(&[policy.as_slice()])
            .expect("construct V1 open/unlink snapshot profile");
        let mut loader = Loader::load_with_hook_reserve(&empty_config_blob(), reserve)
            .expect("load eBPF open/unlink snapshot engine");
        let handle = loader.reload_handle().expect("snapshot handle");
        let caller_pid = handle
            .register_current_pid_alias(std::process::id() as i32)
            .expect("BPF-visible caller pid");
        let target_id = caller_pid as u32 + 3300;
        loader
            .bind_state(
                caller_pid,
                target_id,
                CapState {
                    scope_id: 1,
                    authority_mask: AUTH_REPLACE_SNAPSHOT,
                    target_mask: TARGET_SELF,
                    ..CapState::default()
                },
            )
            .expect("bind trusted snapshot controller");
        assert_ne!(
            handle.policy_features & FEAT_OPEN_RULES,
            0,
            "snapshot profile must reserve open/read sink hooks"
        );
        let mut already_open = std::fs::File::open(&read_blocked)
            .expect("open protected file before snapshot activation");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        let expected = handle
            .snapshot_expectation(target_id)
            .expect("initial expectation");
        handle
            .stage_policy_snapshot(caller_pid, target_id, 1, expected, &policy)
            .expect("stage open/unlink snapshot");
        handle
            .commit_policy_snapshot(caller_pid, target_id, 1, expected)
            .expect("commit open/unlink snapshot");

        let mut preopened_contents = String::new();
        let preopened_error = already_open
            .read_to_string(&mut preopened_contents)
            .expect_err("policy replacement must block reads from an already-open fd");
        assert_eq!(preopened_error.raw_os_error(), Some(libc::EPERM));
        let read_error = std::fs::read_to_string(&read_blocked)
            .expect_err("protected read/open should be blocked");
        assert_eq!(read_error.raw_os_error(), Some(libc::EPERM));
        std::fs::OpenOptions::new()
            .write(true)
            .open(&read_blocked)
            .and_then(|mut file| file.write_all(b"changed"))
            .expect("open-only rule must not block ordinary writes");
        assert_eq!(
            std::fs::read_to_string(&unaffected).expect("unaffected read"),
            "normal"
        );

        assert_eq!(
            std::fs::read_to_string(&unlink_blocked).expect("unlink target read"),
            "keep"
        );
        std::fs::OpenOptions::new()
            .append(true)
            .open(&unlink_blocked)
            .and_then(|mut file| file.write_all(b"-write"))
            .expect("unlink-only rule must not block ordinary writes");
        let unlink_error =
            std::fs::remove_file(&unlink_blocked).expect_err("protected unlink should be blocked");
        assert_eq!(unlink_error.raw_os_error(), Some(libc::EPERM));
        assert!(
            unlink_blocked.is_file(),
            "blocked unlink removed the target"
        );

        let events = vec![
            rx.recv_timeout(std::time::Duration::from_secs(2))
                .expect("pre-opened fd violation event"),
            rx.recv_timeout(std::time::Duration::from_secs(2))
                .expect("fresh open violation event"),
            rx.recv_timeout(std::time::Duration::from_secs(2))
                .expect("unlink violation event"),
        ];
        let open_events: Vec<_> = events
            .iter()
            .filter(|event| event.op == OP_OPEN as u32)
            .collect();
        assert_eq!(open_events.len(), 2);
        assert!(open_events
            .iter()
            .all(|event| event.rule_uid == 301 && event.target == read_text));
        let unlink_event = events
            .iter()
            .find(|event| event.op == OP_UNLINK as u32)
            .expect("unlink event");
        assert_eq!(unlink_event.rule_uid, 302);
        assert_eq!(unlink_event.target, "unlink-blocked");
        assert!(events.iter().all(|event| event.blocked));

        let expected = handle
            .snapshot_expectation(target_id)
            .expect("delete expectation");
        handle
            .stage_policy_snapshot(caller_pid, target_id, 2, expected, &empty_config_blob())
            .expect("stage snapshot deletion");
        handle
            .commit_policy_snapshot(caller_pid, target_id, 2, expected)
            .expect("commit snapshot deletion");
        assert_eq!(
            std::fs::read_to_string(&read_blocked).expect("read after policy deletion"),
            "changed"
        );
        std::fs::remove_file(&unlink_blocked).expect("unlink after policy deletion");

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF, active BPF LSM, and loads live eBPF programs"]
    fn immutable_snapshot_workspace_boundary_live_smoke() {
        use std::io::Write;

        let _guard = live_bpf_test_guard_for_profile("minimal");
        let tmp = std::env::temp_dir().join(format!(
            "actplane-snapshot-boundary-smoke-{}",
            std::process::id()
        ));
        let workspace = tmp.join("task");
        let outside_dir = tmp.join("outside-empty");
        std::fs::create_dir_all(&workspace).expect("create workspace");
        std::fs::create_dir_all(&outside_dir).expect("create outside directory");
        let inside = workspace.join("inside.txt");
        let outside = tmp.join("outside.txt");
        std::fs::write(&inside, b"inside").expect("create inside file");
        std::fs::write(&outside, b"outside").expect("create outside file");
        let workspace_prefix = format!("{}/", workspace.display());
        let policy = block_outside_workspace_config_blob(&workspace_prefix);

        let reserve = HookReserve::snapshot_profile_for_policies(&[policy.as_slice()])
            .expect("construct V1 workspace boundary profile");
        let mut loader = Loader::load_with_hook_reserve(&empty_config_blob(), reserve)
            .expect("load V1 workspace boundary engine");
        let handle = loader.reload_handle().expect("snapshot handle");
        let caller_pid = handle
            .register_current_pid_alias(std::process::id() as i32)
            .expect("BPF-visible caller pid");
        let target_id = caller_pid as u32 + 3400;
        loader
            .bind_state(
                caller_pid,
                target_id,
                CapState {
                    scope_id: 1,
                    authority_mask: AUTH_REPLACE_SNAPSHOT,
                    target_mask: TARGET_SELF,
                    ..CapState::default()
                },
            )
            .expect("bind trusted snapshot controller");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        let expected = handle
            .snapshot_expectation(target_id)
            .expect("initial expectation");
        handle
            .stage_policy_snapshot(caller_pid, target_id, 1, expected, &policy)
            .expect("stage workspace boundary");
        handle
            .commit_policy_snapshot(caller_pid, target_id, 1, expected)
            .expect("commit workspace boundary");

        assert_eq!(
            std::fs::read_to_string(&inside).expect("inside read allowed"),
            "inside"
        );
        assert_eq!(
            std::fs::read_to_string(&outside)
                .expect_err("outside read blocked")
                .raw_os_error(),
            Some(libc::EPERM)
        );
        std::fs::OpenOptions::new()
            .append(true)
            .open(&inside)
            .and_then(|mut file| file.write_all(b"-write"))
            .expect("inside write allowed");
        assert_eq!(
            std::fs::OpenOptions::new()
                .append(true)
                .open(&outside)
                .expect_err("outside write blocked")
                .raw_os_error(),
            Some(libc::EPERM)
        );
        std::fs::remove_file(&inside).expect("inside unlink allowed");
        assert_eq!(
            std::fs::remove_file(&outside)
                .expect_err("outside unlink blocked")
                .raw_os_error(),
            Some(libc::EPERM)
        );
        assert_eq!(
            std::fs::remove_dir(&outside_dir)
                .expect_err("outside rmdir blocked")
                .raw_os_error(),
            Some(libc::EPERM)
        );

        let events: Vec<_> = (0..4)
            .map(|_| {
                rx.recv_timeout(std::time::Duration::from_secs(2))
                    .expect("workspace boundary event")
            })
            .collect();
        assert_eq!(
            events
                .iter()
                .filter(|event| event.op == OP_OPEN as u32 && event.rule_uid == 401)
                .count(),
            1
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| event.op == OP_WRITE as u32 && event.rule_uid == 402)
                .count(),
            1
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| event.op == OP_UNLINK as u32 && event.rule_uid == 403)
                .count(),
            2
        );
        assert!(events.iter().all(|event| event.blocked));

        let expected = handle
            .snapshot_expectation(target_id)
            .expect("delete expectation");
        handle
            .stage_policy_snapshot(caller_pid, target_id, 2, expected, &empty_config_blob())
            .expect("stage boundary deletion");
        handle
            .commit_policy_snapshot(caller_pid, target_id, 2, expected)
            .expect("commit boundary deletion");
        std::fs::remove_file(&outside).expect("outside unlink after policy deletion");
        std::fs::remove_dir(&outside_dir).expect("outside rmdir after policy deletion");

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "requires root/CAP_BPF, active BPF LSM, and loads live eBPF programs"]
    fn immutable_snapshot_network_add_edit_delete_same_process_smoke() {
        use std::io::ErrorKind;
        use std::net::TcpStream;

        let _guard = live_bpf_test_guard_for_profile("minimal");
        let stable_rule_uid = 202;
        let reserve = HookReserve::snapshot_profile_for_policies(&[])
            .expect("construct V1 snapshot hook profile");
        let mut loader = Loader::load_with_hook_reserve(&empty_config_blob(), reserve)
            .expect("load eBPF snapshot engine");
        let handle = loader.reload_handle().expect("snapshot handle");
        let caller_pid = handle.current_kernel_pid().expect("BPF-visible caller pid");
        let target_id = caller_pid as u32 + 4000;
        loader
            .bind_state(
                caller_pid,
                target_id,
                CapState {
                    scope_id: 1,
                    authority_mask: AUTH_REPLACE_SNAPSHOT,
                    target_mask: TARGET_SELF,
                    ..CapState::default()
                },
            )
            .expect("bind trusted snapshot controller");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        let loopback = 127u32 | (1u32 << 24);
        let loopback_2 = 127u32 | (2u32 << 24);
        let expected = handle
            .snapshot_expectation(target_id)
            .expect("ADD expectation");
        handle
            .stage_policy_snapshot(
                caller_pid,
                target_id,
                1,
                expected,
                &block_connect_config_blob(loopback, stable_rule_uid),
            )
            .expect("stage ADD network snapshot");
        let first_active = handle
            .commit_policy_snapshot(caller_pid, target_id, 1, expected)
            .expect("commit ADD network snapshot");
        let first_error = TcpStream::connect(("127.0.0.1", 9)).expect_err("connect must fail");
        assert_eq!(first_error.kind(), ErrorKind::PermissionDenied);
        let first_event = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("ADD network snapshot event");
        assert_eq!(first_event.pid, caller_pid);
        assert_eq!(first_event.policy_snapshot_id, 1);
        assert_eq!(first_event.policy_epoch, first_active.epoch);
        assert_eq!(first_event.rule_uid, stable_rule_uid as u64);

        let expected = handle
            .snapshot_expectation(target_id)
            .expect("EDIT network expectation");
        handle
            .stage_policy_snapshot(
                caller_pid,
                target_id,
                2,
                expected,
                &block_connect_config_blob(loopback_2, stable_rule_uid),
            )
            .expect("stage EDIT network snapshot");
        let network_active = handle
            .commit_policy_snapshot(caller_pid, target_id, 2, expected)
            .expect("commit EDIT network snapshot");
        let old_target = TcpStream::connect(("127.0.0.1", 9)).expect_err("port 9 is closed");
        assert_ne!(old_target.kind(), ErrorKind::PermissionDenied);
        let connect_error = TcpStream::connect(("127.0.0.2", 9)).expect_err("connect must fail");
        assert_eq!(connect_error.kind(), ErrorKind::PermissionDenied);
        let network_event = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("network snapshot event");
        assert_eq!(network_event.policy_snapshot_id, 2);
        assert_eq!(network_event.policy_epoch, network_active.epoch);
        assert_eq!(network_event.rule_uid, stable_rule_uid as u64);

        let expected = handle
            .snapshot_expectation(target_id)
            .expect("delete expectation");
        handle
            .stage_policy_snapshot(caller_pid, target_id, 3, expected, &empty_config_blob())
            .expect("stage empty snapshot");
        handle
            .commit_policy_snapshot(caller_pid, target_id, 3, expected)
            .expect("commit empty snapshot");
        let after_delete = TcpStream::connect(("127.0.0.2", 9)).expect_err("port 9 is closed");
        assert_ne!(after_delete.kind(), ErrorKind::PermissionDenied);
        assert!(rx
            .recv_timeout(std::time::Duration::from_millis(300))
            .is_err());

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
    }

    #[test]
    #[ignore = "requires root/CAP_BPF and loads live eBPF programs"]
    fn append_policy_delta_admits_domain_local_declassify_smoke() {
        let empty = empty_config_blob();
        let label = 1u64;
        let caller_pid = std::process::id() as i32;
        let target_id = 43;
        let delegate_target_id = 44;
        let submitter_domain_id = 45;

        let tmp =
            std::env::temp_dir().join(format!("actplane-runtime-declass-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let src = tmp.join("secret.txt");
        std::fs::write(&src, "classified\n").expect("write secret");
        let hit_path = tmp.join("apdeclasshit");
        std::fs::copy("/bin/true", &hit_path).expect("copy /bin/true");
        let runner = tmp.join("runner.sh");
        std::fs::write(&runner, "exec \"$1\"\n").expect("write runner");

        let source_rule = source_open_then_notify_exec_config_blob(
            src.to_str().expect("source path"),
            "apdeclasshit",
            label,
        );
        let declassify = declassify_exec_config_blob("sh", label);

        let mut loader = Loader::load_with_hook_reserve(&empty, HookReserve::runtime_file_delta())
            .expect("load eBPF engine");
        loader
            .bind_state(
                caller_pid,
                submitter_domain_id,
                CapState {
                    scope_id: 1,
                    authority_mask: AUTH_DELEGATE,
                    ..CapState::default()
                },
            )
            .expect("bind delegated submitter domain");
        let mut delegated_actor = spawn_stopped_shell("sleep 30");
        wait_until_stopped(&delegated_actor);
        let delegated_actor_pid = delegated_actor.id() as i32;
        let base_state = CapState {
            scope_id: 1,
            authority_mask: AUTH_BIND_RULE | AUTH_ADD_LABEL,
            target_mask: TARGET_SELF,
            label_mask: label,
            ..CapState::default()
        };
        loader
            .bind_state(delegated_actor_pid, delegate_target_id, base_state)
            .expect("bind delegated actor domain");
        let handle = loader.reload_handle().expect("policy delta handle");
        let err = handle
            .append_policy_delta(delegated_actor_pid, delegate_target_id, &declassify)
            .expect_err("declassify delta without AUTH_DECLASSIFY");
        assert!(
            err.to_string().contains("lacks runtime authority"),
            "unexpected error: {err}"
        );
        loader
            .bind_state(
                delegated_actor_pid,
                delegate_target_id,
                CapState {
                    authority_mask: AUTH_BIND_RULE | AUTH_ADD_LABEL | AUTH_DECLASSIFY,
                    ..base_state
                },
            )
            .expect("grant delegated actor declassify authority");
        handle
            .append_policy_delta(delegated_actor_pid, delegate_target_id, &declassify)
            .expect("delegated domain-local declassify delta");
        let _ = delegated_actor.kill();
        let _ = delegated_actor.wait();

        loader
            .bind_state(
                caller_pid,
                target_id,
                CapState {
                    authority_mask: AUTH_BIND_RULE | AUTH_ADD_LABEL | AUTH_DECLASSIFY,
                    ..base_state
                },
            )
            .expect("bind caller domain");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let run_stop = std::sync::Arc::clone(&stop);
        let run_thread = std::thread::spawn(move || {
            loader.run(&run_stop, |v| {
                let _ = tx.send(v);
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        handle
            .append_policy_delta(caller_pid, target_id, &source_rule)
            .expect("append source/rule delta");

        let command = format!(
            "IFS= read -r _ < '{}'; exec /bin/sh '{}' '{}'",
            src.display(),
            runner.display(),
            hit_path.display()
        );
        let status = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&command)
            .status()
            .expect("run labeled flow before declassify");
        assert!(status.success());
        let v = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("violation before declassify");
        assert!(
            v.target.ends_with("apdeclasshit"),
            "target was {}",
            v.target
        );
        assert_eq!(v.op, OP_EXEC as u32);
        assert_eq!(v.domain_id, target_id);
        assert_eq!(v.session_root, caller_pid);
        assert_eq!(v.matched_label, label);
        assert_eq!(v.matched_labels, label);
        while rx.try_recv().is_ok() {}

        handle
            .append_policy_delta(caller_pid, target_id, &declassify)
            .expect("append domain-local declassify delta");
        let status = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&command)
            .status()
            .expect("run labeled flow after declassify");
        assert!(status.success());
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(300))
                .is_err(),
            "declassified flow still matched local rule"
        );

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        run_thread
            .join()
            .expect("join ring thread")
            .expect("run loop");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
