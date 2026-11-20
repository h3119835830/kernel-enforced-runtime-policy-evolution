use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::process::CommandExt;

fn actplane() -> &'static str {
    env!("CARGO_BIN_EXE_actplane")
}

struct WatchProcess {
    child: Child,
    stderr_path: std::path::PathBuf,
}

impl WatchProcess {
    fn start_with_attach_pid(
        policy: &std::path::Path,
        cwd: &std::path::Path,
        attach_pid: i32,
    ) -> Option<Self> {
        let attach_pid = attach_pid.to_string();
        let pin_root = bpf_pin_root();
        let mut command = if unsafe { libc::geteuid() } == 0 {
            let mut command = Command::new(actplane());
            command.env("ACTPLANE_ATTACH_PID", &attach_pid);
            command.env("ACTPLANE_BPF_PIN_ROOT", &pin_root);
            command
        } else if passwordless_sudo_available() {
            let mut command = Command::new("sudo");
            command.arg("-E").arg("env");
            command.arg(format!("ACTPLANE_ATTACH_PID={attach_pid}"));
            command.arg(format!("ACTPLANE_BPF_PIN_ROOT={pin_root}"));
            command.arg(actplane());
            command
        } else {
            return None;
        };
        command.args(["--policy", policy.to_str().expect("policy path"), "watch"]);
        let stdout_path = cwd.join("watch.out");
        let stderr_path = cwd.join("watch.err");
        let stdout = std::fs::File::create(&stdout_path).expect("watch stdout");
        let stderr = std::fs::File::create(&stderr_path).expect("watch stderr");
        command
            .current_dir(cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr));
        #[cfg(unix)]
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().expect("spawn actplane watch");
        Some(Self { child, stderr_path })
    }

    fn stop(&mut self) {
        #[cfg(unix)]
        {
            let _ = unsafe { libc::kill(-(self.child.id() as i32), libc::SIGINT) };
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if self.child.try_wait().ok().flatten().is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        #[cfg(unix)]
        {
            let _ = unsafe { libc::kill(-(self.child.id() as i32), libc::SIGTERM) };
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn stderr(&self) -> String {
        std::fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }
}

impl Drop for WatchProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

struct FakeAgent {
    child: Child,
    probe_result: std::path::PathBuf,
}

impl FakeAgent {
    fn start(name: &str, probe_target: &std::path::Path, probe_result: &std::path::Path) -> Self {
        let child = Command::new("/usr/bin/python3")
            .arg("-c")
            .arg(
                r#"
import signal
import sys

target, result = sys.argv[1], sys.argv[2]

def probe(_signal, _frame):
    try:
        with open(target, "ab", buffering=0) as stream:
            stream.write(b"x")
        outcome = "allowed"
    except PermissionError:
        outcome = "blocked"
    except OSError as error:
        outcome = f"error:{error.errno}"
    with open(result, "w", encoding="utf-8") as stream:
        stream.write(outcome)

signal.signal(signal.SIGUSR1, probe)
with open(result, "w", encoding="utf-8") as stream:
    stream.write("ready")
while True:
    signal.pause()
"#,
            )
            .arg(probe_target)
            .arg(probe_result)
            .arg(name)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn fake agent root");
        let deadline = Instant::now() + Duration::from_secs(3);
        while std::fs::read_to_string(probe_result).unwrap_or_default() != "ready" {
            assert!(
                Instant::now() < deadline,
                "fake agent did not initialize its probe handler"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        Self {
            child,
            probe_result: probe_result.to_path_buf(),
        }
    }

    fn pid(&self) -> i32 {
        self.child.id() as i32
    }

    fn probe_write(&self) -> String {
        std::fs::write(&self.probe_result, "ready").expect("reset probe result");
        let rc = unsafe { libc::kill(self.pid(), libc::SIGUSR1) };
        assert_eq!(
            rc,
            0,
            "signal fake agent probe: {}",
            std::io::Error::last_os_error()
        );
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let outcome = std::fs::read_to_string(&self.probe_result).unwrap_or_default();
            if outcome != "ready" {
                return outcome;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for fake agent write probe"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for FakeAgent {
    fn drop(&mut self) {
        self.stop();
    }
}

fn passwordless_sudo_available() -> bool {
    Command::new("sudo")
        .args(["-n", "true"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn bpf_pin_root() -> String {
    let run_id = std::env::var("GITHUB_RUN_ID").unwrap_or_else(|_| "local".to_string());
    let attempt = std::env::var("GITHUB_RUN_ATTEMPT").unwrap_or_else(|_| "0".to_string());
    format!(
        "/sys/fs/bpf/actplane/test-watch-{run_id}-{attempt}-{}",
        std::process::id()
    )
}

fn reset_bpf_pin_root() {
    let root = bpf_pin_root();
    let mut command = if unsafe { libc::geteuid() } == 0 {
        Command::new("rm")
    } else if passwordless_sudo_available() {
        let mut command = Command::new("sudo");
        command.arg("-n");
        command
    } else {
        return;
    };
    let _ = command
        .args(["-rf", &root])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn pinned_map_entry_count(name: &str) -> usize {
    let path = std::path::Path::new(&bpf_pin_root())
        .join("maps")
        .join(name);
    let mut command = if unsafe { libc::geteuid() } == 0 {
        Command::new("bpftool")
    } else {
        let mut command = Command::new("sudo");
        command.args(["-n", "bpftool"]);
        command
    };
    let output = command
        .args(["-j", "map", "dump", "pinned"])
        .arg(path)
        .output()
        .expect("dump pinned BPF map");
    assert!(
        output.status.success(),
        "dump pinned BPF map failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice::<serde_json::Value>(&output.stdout)
        .expect("parse pinned BPF map dump")
        .as_array()
        .expect("pinned BPF map dump is an array")
        .len()
}

fn test_child_id(offset: u32) -> u32 {
    0x5000_0000 | ((std::process::id() & 0xffff) << 12) | (offset & 0x0fff)
}

#[test]
#[ignore = "requires root/CAP_BPF or passwordless sudo and loads live eBPF programs"]
fn watch_exposes_repo_local_control_socket_privileged() {
    reset_bpf_pin_root();
    let tmp = tempfile::tempdir().expect("tempdir");
    let probe_target = tmp.path().join("posthoc-attach-blocked");
    let probe_result = tmp.path().join("posthoc-attach-result");
    std::fs::write(&probe_target, b"").expect("create post-hoc attach probe target");
    let mut agent = FakeAgent::start("actplane-watch-control-agent", &probe_target, &probe_result);
    let child_id = test_child_id(1);
    let nested_parent_id = test_child_id(2);
    let nested_rejected_id = test_child_id(3);
    let policy = tmp.path().join("actplane.yaml");
    std::fs::write(
        &policy,
        format!(
            r#"
version: 1
policy: |
  source COMMAND = exec "**"
  rule posthoc-attach-guard:
    block write file "{}" if COMMAND
    because "post-hoc attach must bind the BPF-visible target pid"
"#,
            probe_target.display()
        ),
    )
    .expect("write policy");

    let Some(mut watch) = WatchProcess::start_with_attach_pid(&policy, tmp.path(), agent.pid())
    else {
        eprintln!("skipping privileged watch control e2e: no root/CAP_BPF or passwordless sudo");
        agent.stop();
        return;
    };
    let control_state = tmp.path().join(".actplane").join("control.json");
    wait_for_control_state(&mut watch, &control_state);

    let status = actplane_output(&policy, tmp.path(), &["control", "status"]);
    assert!(status.contains("\"attached\": true"), "{status}");
    let agent_pid_arg = agent.pid().to_string();
    let resolved = actplane_output(
        &policy,
        tmp.path(),
        &["control", "resolve-pid", "--pid", &agent_pid_arg],
    );
    let resolved_json: serde_json::Value =
        serde_json::from_str(&resolved).expect("resolved pid JSON");
    assert_eq!(
        resolved_json["namespace_pid"].as_i64(),
        Some(agent.pid() as i64)
    );
    assert!(
        resolved_json["kernel_pid"]
            .as_i64()
            .is_some_and(|pid| pid > 0)
    );
    assert_eq!(
        agent.probe_write(),
        "blocked",
        "post-hoc attached target did not enter the enforced domain"
    );

    let mut status_threads = Vec::new();
    for _ in 0..8 {
        let policy = policy.clone();
        let cwd = tmp.path().to_path_buf();
        status_threads.push(std::thread::spawn(move || {
            for _ in 0..4 {
                let status = actplane_output(&policy, &cwd, &["control", "status"]);
                assert!(status.contains("\"attached\": true"), "{status}");
            }
        }));
    }
    for thread in status_threads {
        thread.join().expect("concurrent status thread");
    }

    let child_id_arg = child_id.to_string();
    let launch = Command::new(actplane())
        .current_dir(tmp.path())
        .arg("--policy")
        .arg(policy.to_str().expect("policy path"))
        .args([
            "control",
            "launch-child",
            "--child-id",
            &child_id_arg,
            "--",
            "/bin/sh",
            "-c",
            "echo watch-control-line; sleep 30",
        ])
        .output()
        .expect("control launch-child");
    assert!(
        launch.status.success(),
        "launch-child failed: {}\n{}",
        String::from_utf8_lossy(&launch.stdout),
        String::from_utf8_lossy(&launch.stderr)
    );

    let logs = poll_child_logs(&policy, tmp.path(), child_id, "watch-control-line");
    assert!(logs.contains("watch-control-line"), "{logs}");

    let terminate = actplane_output(
        &policy,
        tmp.path(),
        &["control", "stop", "--child-id", &child_id_arg],
    );
    assert!(
        terminate.contains(&format!("child domain {child_id}"))
            || terminate.contains("already exited"),
        "{terminate}"
    );

    let nested_script = format!(
        r#"
exec {actplane} --policy {policy} control launch-child --child-id {nested_rejected_id} -- /bin/true
"#,
        actplane = actplane(),
        policy = policy.display(),
        nested_rejected_id = nested_rejected_id,
    );
    launch_child(&policy, tmp.path(), nested_parent_id, &nested_script);
    let nested_logs = poll_child_logs(
        &policy,
        tmp.path(),
        nested_parent_id,
        "not trusted parent domain",
    );
    assert!(
        nested_logs.contains("not trusted parent domain"),
        "bound child-domain peer was not rejected as expected: {nested_logs}"
    );
    let children = actplane_output(&policy, tmp.path(), &["control", "children"]);
    let children_json: serde_json::Value = serde_json::from_str(&children).expect("children JSON");
    let created_nested_child = children_json
        .as_array()
        .expect("children array")
        .iter()
        .any(|child| child["child_id"].as_u64() == Some(nested_rejected_id.into()));
    assert!(
        !created_nested_child,
        "rejected nested launch still created child domain {nested_rejected_id}: {children}"
    );
    assert_eq!(
        pinned_map_entry_count("cap_pid_alias"),
        1,
        "external target and control-peer aliases must be transient"
    );

    watch.stop();
    agent.stop();
    assert!(
        !control_state.exists(),
        "control state remained after graceful watch shutdown"
    );

    let marker = tmp.path().join("cleanup-marker");
    std::fs::File::create(&marker)
        .and_then(|mut f| writeln!(f, "ok"))
        .expect("tempdir remains writable by the test user");
}

#[test]
#[ignore = "requires root/CAP_BPF or passwordless sudo and loads live eBPF programs"]
fn watch_rejects_missing_external_pid_privileged() {
    reset_bpf_pin_root();
    let tmp = tempfile::tempdir().expect("tempdir");
    let policy = tmp.path().join("actplane.yaml");
    std::fs::write(
        &policy,
        r#"
version: 1
policy: |
  source COMMAND = exec "**"
  rule noop:
    notify exec "__actplane_never__" if COMMAND
    because "noop"
"#,
    )
    .expect("write policy");
    let missing_pid = i32::MAX - 1;
    let Some(mut watch) = WatchProcess::start_with_attach_pid(&policy, tmp.path(), missing_pid)
    else {
        eprintln!("skipping privileged missing-pid attach: no root/CAP_BPF or passwordless sudo");
        return;
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = watch.child.try_wait().expect("poll failed watch") {
            assert!(
                !status.success(),
                "missing target attach unexpectedly succeeded"
            );
            let stderr = watch.stderr();
            assert!(
                stderr.contains("resolve watch pid") || stderr.contains("No such process"),
                "unexpected missing target error: {stderr}"
            );
            assert!(
                !tmp.path().join(".actplane").join("control.json").exists(),
                "failed attach published a control endpoint"
            );
            return;
        }
        assert!(
            Instant::now() < deadline,
            "missing target attach did not fail closed; stderr: {}",
            watch.stderr()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn wait_for_control_state(watch: &mut WatchProcess, path: &std::path::Path) {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        if path.is_file() {
            return;
        }
        if let Some(status) = watch.child.try_wait().expect("poll watch") {
            panic!(
                "watch exited early with {status}; stderr: {}",
                watch.stderr()
            );
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {}; stderr: {}",
            path.display(),
            watch.stderr()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn actplane_output(policy: &std::path::Path, cwd: &std::path::Path, args: &[&str]) -> String {
    let output = Command::new(actplane())
        .current_dir(cwd)
        .arg("--policy")
        .arg(policy)
        .args(args)
        .output()
        .expect("run actplane");
    assert!(
        output.status.success(),
        "actplane {:?} failed: {}\n{}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn launch_child(policy: &std::path::Path, cwd: &std::path::Path, child_id: u32, script: &str) {
    let output = Command::new(actplane())
        .current_dir(cwd)
        .arg("--policy")
        .arg(policy)
        .args([
            "control",
            "launch-child",
            "--child-id",
            &child_id.to_string(),
            "--",
            "/bin/sh",
            "-c",
            script,
        ])
        .output()
        .expect("control launch-child");
    assert!(
        output.status.success(),
        "launch-child {child_id} failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn poll_child_logs(
    policy: &std::path::Path,
    cwd: &std::path::Path,
    child_id: u32,
    needle: &str,
) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let logs = actplane_output(
            policy,
            cwd,
            &[
                "control",
                "logs",
                "--child-id",
                &child_id.to_string(),
                "--stream",
                "both",
            ],
        );
        if logs.contains(needle) {
            return logs;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for child {child_id} logs containing {needle}; saw {logs}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}
