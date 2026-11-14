use std::fs;
use std::process::{Command, Output};

#[cfg(unix)]
use std::io::{BufRead, Write};
#[cfg(unix)]
use std::os::unix::net::UnixListener;
#[cfg(unix)]
use std::time::Duration;

fn actplane() -> &'static str {
    env!("CARGO_BIN_EXE_actplane")
}

fn fixture(name: &str) -> String {
    format!(
        "{}/../../test/policies/{}",
        env!("CARGO_MANIFEST_DIR"),
        name
    )
}

fn example(name: &str) -> String {
    format!(
        "{}/../../examples/linux-task-coldstart/{}",
        env!("CARGO_MANIFEST_DIR"),
        name
    )
}

fn run(args: &[&str]) -> Output {
    Command::new(actplane())
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("run actplane {args:?}: {e}"))
}

#[test]
fn top_level_help_is_engine_focused() {
    let output = run(&["--help"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let stdout = stdout(&output);
    for command in [
        "run", "compile", "init", "doctor", "watch", "attach", "mcp", "control",
    ] {
        assert!(
            stdout.contains(command),
            "missing {command} in help:\n{stdout}"
        );
    }
    for removed in [
        "check",
        "templates",
        "setup",
        "domains",
        "rollout",
        "child-run",
    ] {
        assert!(
            !stdout.contains(&format!("  {removed}")),
            "removed command {removed} still appears in help:\n{stdout}"
        );
    }
}

#[test]
fn removed_top_level_commands_are_not_accepted() {
    for command in [
        "check",
        "templates",
        "setup",
        "domains",
        "rollout",
        "delta",
        "child-run",
    ] {
        let output = run(&[command, "--help"]);
        assert!(
            !output.status.success(),
            "removed command {command} unexpectedly succeeded"
        );
    }
}

#[test]
fn compile_default_prints_domain_summary() {
    let policy = fixture("15_domain_bindings.yaml");
    let output = run(&["--policy", &policy, "--domain", "review", "compile"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let stdout = stdout(&output);
    assert!(stdout.contains("domain: review"));
    assert!(stdout.contains("parent: session"));
    assert!(stdout.contains("policy: no-git-branch, readonly"));
    assert!(!stdout.contains("no-network —"));
}

#[test]
fn compile_json_reports_backend_support_and_static_warnings() {
    let policy = r#"
source NET = endpoint "localhost"
source WILD = endpoint "*.internal"

rule recv-soft:
  notify recv endpoint "*" if true
  because "recv notify"

rule host-connect:
  notify connect endpoint "localhost" if true
  because "hostname connect"
"#;
    let output = run(&["--rule", policy, "compile", "--json"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("compile --json stdout");

    assert_eq!(value["schema"], "actplane.compile.v1");
    assert_eq!(value["ok"], true);
    assert_eq!(value["matrix_scope"], "static_policy_host_support");
    assert_eq!(value["rule_count"], 2);
    assert_eq!(value["backend_support"]["sources"][0]["label"], "NET");
    assert_eq!(value["backend_support"]["sources"][0]["supported"], true);
    assert!(
        value["backend_support"]["sources"][0]["reason"]
            .as_str()
            .unwrap_or("")
            .contains("hostname resolved")
    );
    assert_eq!(value["backend_support"]["sources"][1]["label"], "WILD");
    assert_eq!(value["backend_support"]["sources"][1]["supported"], false);
    assert!(
        value["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|warning| warning["code"] == "endpoint_source_unsupported")
    );
}

#[test]
fn compile_json_reports_policy_load_errors_as_json() {
    let missing = "/tmp/actplane-definitely-missing-policy.yaml";
    let output = run(&["--policy", missing, "compile", "--json"]);
    assert!(!output.status.success());
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("compile --json error stdout");
    assert_eq!(value["schema"], "actplane.compile.v1");
    assert_eq!(value["ok"], false);
    assert_eq!(value["policy_ref"], missing);
    assert!(
        value["error"]
            .as_str()
            .unwrap_or("")
            .contains("reading /tmp/actplane-definitely-missing-policy.yaml")
    );
}

#[test]
fn compile_explain_writes_report_artifact() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("review.txt");
    let policy = r#"
source AGENT = exec "**"

rule no-network:
  notify connect endpoint "*" if AGENT unless target "127."
  because "network review"
"#;
    let output = run(&[
        "--rule",
        policy,
        "compile",
        "--explain",
        "--report-out",
        out.to_str().unwrap(),
    ]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert!(
        output.stdout.is_empty(),
        "stdout should be empty when writing --report-out: {}",
        stdout(&output)
    );
    assert!(stderr(&output).contains("wrote policy review"));
    let artifact = fs::read_to_string(&out).unwrap();
    assert!(artifact.contains("ActPlane policy review"));
    assert!(artifact.contains("rule no-network"));
    assert!(artifact.contains("review scope: selected policy"));
}

#[test]
fn compile_report_out_requires_report_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("review.txt");
    let policy = r#"
rule noop:
  notify exec "git" if true
  because "noop"
"#;
    let output = run(&[
        "--rule",
        policy,
        "compile",
        "--report-out",
        out.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("--report-out requires --json or --explain"));
}

#[test]
fn compile_domains_lists_effective_bindings() {
    let policy = fixture("15_domain_bindings.yaml");
    let output = run(&["--policy", &policy, "compile", "--domains"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let stdout = stdout(&output);
    assert!(stdout.contains("* review"));
    assert!(stdout.contains("  session"));
    assert!(stdout.contains("policy: no-git-branch, no-network"));
    assert!(stdout.contains("policy: no-git-branch, readonly"));
}

#[test]
fn compile_writes_kernel_blob() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("policy.bin");
    let policy = fixture("15_domain_bindings.yaml");
    let output = run(&[
        "--policy",
        &policy,
        "--domain",
        "review",
        "compile",
        "--out",
        out.to_str().unwrap(),
    ]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert!(out.is_file());
    let stderr = stderr(&output);
    assert!(stderr.contains("domain `review`"));
    assert!(stderr.contains("policy: no-git-branch, readonly"));
    assert!(stderr.contains("compiled 2 rule(s)"));
}

#[test]
fn compile_out_respects_force() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("policy.bin");
    fs::write(&out, b"keep").unwrap();
    let policy = fixture("15_domain_bindings.yaml");

    let output = run(&[
        "--policy",
        &policy,
        "compile",
        "--out",
        out.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("already exists"));
    assert_eq!(fs::read(&out).unwrap(), b"keep");

    let output = run(&[
        "--policy",
        &policy,
        "compile",
        "--out",
        out.to_str().unwrap(),
        "--force",
    ]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert_ne!(fs::read(&out).unwrap(), b"keep");
}

#[test]
fn init_lists_and_writes_templates_without_templates_command() {
    let output = run(&["init", "--list-templates"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let list_stdout = stdout(&output);
    assert!(list_stdout.contains("ActPlane policy templates"));
    assert!(list_stdout.contains("no-secret-egress"));
    assert!(list_stdout.contains("test-before-commit"));

    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("actplane.yaml");
    let output = run(&[
        "init",
        "--template",
        "workspace-confinement",
        "--set",
        "agent_exec=codex",
        "--set",
        "writable_path=/repo/**",
        "--out",
        out.to_str().unwrap(),
    ]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let written = fs::read_to_string(&out).unwrap();
    assert!(written.contains("# Parameter writable_path: /repo/**"));
    assert!(written.contains("source AGENT = exec \"codex\""));
    assert!(written.contains("unless target \"/repo/**\""));

    let compile = run(&["--policy", out.to_str().unwrap(), "compile", "--explain"]);
    assert!(compile.status.success(), "stderr: {}", stderr(&compile));
    assert!(stdout(&compile).contains("rule workspace-confinement"));
}

#[test]
fn init_generate_writes_candidate_policy() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(
        tmp.path().join("AGENTS.md"),
        "Do not run git branch or git worktree. Run pytest before committing. Keep secrets safe.",
    )
    .unwrap();
    fs::create_dir(tmp.path().join("src")).unwrap();
    fs::create_dir(tmp.path().join("tests")).unwrap();
    let policy = tmp.path().join("candidate.yaml");

    let output = Command::new(actplane())
        .current_dir(tmp.path())
        .args(["init", "--generate", "--out", policy.to_str().unwrap()])
        .output()
        .expect("run init --generate");
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert!(stderr(&output).contains("selected no-git-branch"));
    assert!(stderr(&output).contains("selected test-before-commit"));
    assert!(stderr(&output).contains("selected no-secret-egress"));

    let written = fs::read_to_string(&policy).unwrap();
    assert!(written.contains("ActPlane candidate policy generated"));
    assert!(written.contains("# template: no-git-branch"));
    assert!(written.contains("rule no-git-branch:"));
}

#[test]
fn linux_coldstart_reference_package_compiles_and_declares_boundaries() {
    let baseline = example("actplane-baseline.yaml");
    let output = run(&[
        "--policy", &baseline, "--domain", "task", "compile", "--json",
    ]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let baseline_json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("baseline compile json");
    assert_eq!(baseline_json["ok"], true);
    // The compile report counts lowered clauses, not named rule blocks:
    // one secret-egress sink, two self-protection sinks, and five privileged
    // executable sinks.
    assert_eq!(baseline_json["rule_count"], 8);

    let snapshot = fs::read_to_string(example("task-snapshot.dsl")).unwrap();
    let output = run(&["--rule", &snapshot, "compile", "--json"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let snapshot_json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("snapshot compile json");
    assert_eq!(snapshot_json["ok"], true);
    assert_eq!(snapshot_json["rule_count"], 2);

    let fixed = fs::read_to_string(example("agentscope-fixed-baseline.dsl")).unwrap();
    let output = run(&["--rule", &fixed, "compile", "--json"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let fixed_json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("AgentScope fixed baseline compile json");
    assert_eq!(fixed_json["ok"], true);
    assert_eq!(fixed_json["rule_count"], 73);

    let package: serde_yaml::Value =
        serde_yaml::from_str(&fs::read_to_string(example("package.yaml")).unwrap())
            .expect("cold-start package yaml");
    assert_eq!(
        package["schema"].as_str(),
        Some("actplane.coldstart.package/v1")
    );
    assert_eq!(
        package["artifacts"]["linux_ceiling"]["status"].as_str(),
        Some("external-enforcement-required")
    );
    assert_eq!(
        package["artifacts"]["agentscope_projection"]["status"].as_str(),
        Some("importable-after-preview-as-drafts")
    );
    assert_eq!(
        package["evolution"]["widening_or_replacement"]["method"].as_str(),
        Some("immutable-snapshot-stage-commit-query")
    );

    let ceiling: serde_yaml::Value =
        serde_yaml::from_str(&fs::read_to_string(example("linux-ceiling.yaml")).unwrap())
            .expect("linux ceiling yaml");
    assert_eq!(ceiling["target"]["os"].as_str(), Some("linux"));
    assert_eq!(
        ceiling["status"]["actplane_loadable"].as_bool(),
        Some(false)
    );

    let projection: serde_yaml::Value =
        serde_yaml::from_str(&fs::read_to_string(example("agentscope-projection.yaml")).unwrap())
            .expect("AgentScope projection yaml");
    assert_eq!(
        projection["schema"].as_str(),
        Some("agentscope.policy-package/v1")
    );
    assert_eq!(
        projection["compatibility"]["import_mode"].as_str(),
        Some("template-child-drafts")
    );
    assert_eq!(projection["policies"].as_sequence().unwrap().len(), 8);
    assert!(
        projection["policies"]
            .as_sequence()
            .unwrap()
            .iter()
            .all(|item| {
                item["event_model"].as_str() == Some("single_event")
                    && item["requested_status"].as_str() == Some("draft")
                    && item["dsl"]["mode"].as_str() == Some("template_rendered")
            })
    );
    assert!(
        projection["assistant_fillable"]
            .as_sequence()
            .unwrap()
            .iter()
            .any(|item| { item["event_model"].as_str() == Some("cross_event") })
    );
    assert_eq!(
        projection["external_controls"].as_sequence().unwrap().len(),
        8
    );
    assert_eq!(
        projection["projection_gaps"].as_sequence().unwrap().len(),
        3
    );

    let gaps = fs::read_to_string(example("template-gap-report.md")).unwrap();
    for required_gap in [
        "no_new_privs",
        "Landlock",
        "seccomp",
        "cgroup v2",
        "Multiple writable roots",
        "Authenticated user identity",
    ] {
        assert!(
            gaps.contains(required_gap),
            "template gap report omitted {required_gap}"
        );
    }
}

#[test]
fn run_help_exposes_child_domain_delta_flags() {
    let output = run(&["run", "--help"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let stdout = stdout(&output);
    assert!(stdout.contains("--parent-domain"));
    assert!(stdout.contains("--child-id"));
    assert!(stdout.contains("--scope-id"));
    assert!(stdout.contains("--delta"));
    assert!(stdout.contains("--delta-text"));
    assert!(stdout.contains("--approved-by"));
    assert!(stdout.contains("--approval-ref"));
    assert!(stdout.contains("--generated-by"));
}

#[test]
fn run_accepts_global_domain_flag_after_subcommand() {
    let output = run(&["run", "--domain", "review", "--help"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let stdout = stdout(&output);
    assert!(stdout.contains("--domain <DOMAIN>"));
    assert!(stdout.contains("--parent-domain"));
}

#[test]
fn watch_help_exposes_parent_domain_flag() {
    let output = run(&["watch", "--help"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let stdout = stdout(&output);
    assert!(stdout.contains("--parent-domain"));
}

#[test]
fn attach_help_exposes_existing_process_domain_flags() {
    let output = run(&["attach", "--help"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let stdout = stdout(&output);
    assert!(stdout.contains("--pid"));
    assert!(stdout.contains("--parent-domain"));
    assert!(stdout.contains("--child-domain"));
    assert!(stdout.contains("--domain-id"));
    assert!(stdout.contains("--child-id"));
    assert!(stdout.contains("--scope-id"));
    assert!(stdout.contains("--delta"));
    assert!(stdout.contains("--delta-text"));
    assert!(stdout.contains("--approved-by"));
    assert!(stdout.contains("--approval-ref"));
    assert!(stdout.contains("--generated-by"));
    assert!(stdout.contains("foreground engine"));
    assert!(stdout.contains("post-hoc"));
}

#[test]
fn run_parent_domain_rejects_runtime_delta_mode() {
    let output = run(&[
        "run",
        "--parent-domain",
        "--domain",
        "review",
        "--delta-text",
        "rule child:\n  notify exec \"git\" if true\n  because \"child\"",
        "/bin/true",
    ]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("--parent-domain cannot be combined"));
}

#[test]
fn control_help_exposes_already_running_engine_commands() {
    let output = run(&["control", "--help"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let stdout = stdout(&output);
    for command in [
        "status",
        "bind-child",
        "delta",
        "snapshot",
        "launch-child",
        "children",
        "logs",
        "stop",
        "restart",
    ] {
        assert!(
            stdout.contains(command),
            "missing {command} in help:\n{stdout}"
        );
    }
    for removed in [
        "append-delta",
        "list-children",
        "terminate-child",
        "restart-child",
    ] {
        assert!(
            !stdout.contains(removed),
            "old control command {removed} still appears in help:\n{stdout}"
        );
    }
}

#[test]
fn control_snapshot_help_exposes_cas_and_immutable_snapshot_inputs() {
    let stage = run(&["control", "snapshot", "stage", "--help"]);
    assert!(stage.status.success(), "stderr: {}", stderr(&stage));
    let stage_help = stdout(&stage);
    for flag in [
        "--target-id",
        "--snapshot-id",
        "--expected-snapshot-id",
        "--expected-epoch",
        "--expected-append-rule-head",
        "--expected-append-update-head",
        "--policy",
    ] {
        assert!(
            stage_help.contains(flag),
            "missing {flag} in stage help:\n{stage_help}"
        );
    }
    for command in ["commit", "query", "abort"] {
        let output = run(&["control", "snapshot", command, "--help"]);
        assert!(
            output.status.success(),
            "{command} stderr: {}",
            stderr(&output)
        );
        assert!(stdout(&output).contains("--target-id"));
    }
    let launch = run(&["control", "launch-child", "--help"]);
    assert!(launch.status.success(), "stderr: {}", stderr(&launch));
    assert!(stdout(&launch).contains("--snapshot"));
    assert!(stdout(&launch).contains("--snapshot-id"));
}

#[test]
fn control_delta_add_help_exposes_delta_inputs() {
    let output = run(&["control", "delta", "add", "--help"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let stdout = stdout(&output);
    assert!(stdout.contains("--target-id"));
    assert!(stdout.contains("--domain-id"));
    assert!(stdout.contains("--delta"));
    assert!(stdout.contains("--delta-text"));
    assert!(stdout.contains("--approved-by"));
    assert!(stdout.contains("--approval-ref"));
    assert!(stdout.contains("--generated-by"));
}

#[test]
fn renamed_control_commands_report_new_command_names_in_errors() {
    for (args, expected) in [
        (&["control", "logs"][..], "control logs requires"),
        (&["control", "stop"][..], "control stop requires"),
        (&["control", "restart"][..], "control restart requires"),
    ] {
        let output = run(args);
        assert!(!output.status.success());
        assert!(
            stderr(&output).contains(expected),
            "missing `{expected}` in stderr:\n{}",
            stderr(&output)
        );
    }
}

#[cfg(unix)]
#[test]
fn parent_domain_control_mutations_are_rejected_before_socket_connect() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join(".actplane");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(
        state_dir.join("control.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "schema": "actplane.control.v1",
            "pid": std::process::id() as i32,
            "proc_start_time": null,
            "socket_path": tmp.path().join("missing-control.sock"),
            "project_dir": tmp.path(),
            "parent_pid": 1111,
            "parent_domain_id": u32::MAX,
        }))
        .unwrap(),
    )
    .unwrap();

    for args in [
        vec!["attach", "--pid", "1234", "--child-domain"],
        vec!["control", "bind-child", "--pid", "1234"],
        vec![
            "control",
            "delta",
            "add",
            "--delta-text",
            "rule added:\n  notify exec \"git\" if true\n  because \"added\"",
        ],
        vec![
            "control",
            "snapshot",
            "abort",
            "--target-id",
            "7",
            "--snapshot-id",
            "9",
        ],
        vec!["control", "launch-child", "/bin/true"],
    ] {
        let output = Command::new(actplane())
            .current_dir(tmp.path())
            .args(args)
            .output()
            .expect("run parent-domain control mutation");
        assert!(!output.status.success());
        let stderr = stderr(&output);
        assert!(
            stderr.contains("unavailable in --parent-domain mode"),
            "stderr did not explain parent-domain mode:\n{stderr}"
        );
        assert!(
            !stderr.contains("missing-control.sock"),
            "command attempted to connect before rejecting parent-domain mode:\n{stderr}"
        );
    }
}

#[cfg(unix)]
#[test]
fn attach_sends_bind_then_child_delta_over_repo_control_socket() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = tmp.path().join("actplane.yaml");
    fs::write(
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
    .unwrap();

    let socket_path = tmp.path().join("control.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    let state_dir = tmp.path().join(".actplane");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(
        state_dir.join("control.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "schema": "actplane.control.v1",
            "pid": std::process::id() as i32,
            "proc_start_time": null,
            "socket_path": socket_path,
            "project_dir": tmp.path(),
            "parent_pid": 1111,
            "parent_domain_id": 2222,
        }))
        .unwrap(),
    )
    .unwrap();

    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        for response in ["attached", "delta accepted"] {
            let (mut stream, _) = listener.accept().expect("accept control client");
            let mut line = String::new();
            std::io::BufReader::new(stream.try_clone().expect("clone stream"))
                .read_line(&mut line)
                .expect("read request");
            let request: serde_json::Value = serde_json::from_str(&line).expect("request JSON");
            tx.send(request).expect("send request");
            serde_json::to_writer(
                &mut stream,
                &serde_json::json!({ "ok": true, "text": response }),
            )
            .expect("write response");
            writeln!(stream).expect("write response newline");
        }
    });

    let output = Command::new(actplane())
        .current_dir(tmp.path())
        .args([
            "--policy",
            policy.to_str().unwrap(),
            "attach",
            "--pid",
            "1234",
            "--child-domain",
            "--domain-id",
            "4242",
            "--scope-id",
            "7",
            "--delta-text",
            "rule added:\n  notify exec \"git\" if true\n  because \"added\"",
            "--approved-by",
            "reviewer",
            "--approval-ref",
            "ticket-7",
            "--generated-by",
            "cli-test",
        ])
        .output()
        .expect("run attach");
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let stdout = stdout(&output);
    assert!(stdout.contains("attached"));
    assert!(stdout.contains("delta accepted"));

    let bind_request = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("bind control request");
    assert_eq!(bind_request["op"], "bind_child_domain");
    assert_eq!(bind_request["pid"], 1234);
    assert_eq!(bind_request["child_id"], 4242);
    assert_eq!(bind_request["scope_id"], 7);

    let delta_request = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("delta control request");
    assert_eq!(delta_request["op"], "append_policy_delta");
    assert_eq!(delta_request["target_id"], 4242);
    assert!(
        delta_request["policy"]
            .as_str()
            .unwrap()
            .contains("rule added")
    );
    assert_eq!(delta_request["policy_ref"], "--delta-text[0]");
    assert_eq!(delta_request["approved_by"], "reviewer");
    assert_eq!(delta_request["approval_ref"], "ticket-7");
    assert_eq!(delta_request["generated_by"], "cli-test");
    handle.join().expect("control server thread");
}

#[cfg(unix)]
#[test]
fn control_delta_add_sends_append_delta_over_repo_control_socket() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = tmp.path().join("actplane.yaml");
    fs::write(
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
    .unwrap();

    let socket_path = tmp.path().join("control.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    let state_dir = tmp.path().join(".actplane");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(
        state_dir.join("control.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "schema": "actplane.control.v1",
            "pid": std::process::id() as i32,
            "proc_start_time": null,
            "socket_path": socket_path,
            "project_dir": tmp.path(),
            "parent_pid": 1111,
            "parent_domain_id": 2222,
        }))
        .unwrap(),
    )
    .unwrap();

    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept control client");
        let mut line = String::new();
        std::io::BufReader::new(stream.try_clone().expect("clone stream"))
            .read_line(&mut line)
            .expect("read request");
        let request: serde_json::Value = serde_json::from_str(&line).expect("request JSON");
        tx.send(request).expect("send request");
        serde_json::to_writer(
            &mut stream,
            &serde_json::json!({ "ok": true, "text": "delta accepted" }),
        )
        .expect("write response");
        writeln!(stream).expect("write response newline");
    });

    let output = Command::new(actplane())
        .current_dir(tmp.path())
        .args([
            "--policy",
            policy.to_str().unwrap(),
            "control",
            "delta",
            "add",
            "--target-id",
            "4242",
            "--delta-text",
            "rule added:\n  notify exec \"git\" if true\n  because \"added\"",
            "--approved-by",
            "reviewer",
            "--approval-ref",
            "ticket-7",
            "--generated-by",
            "cli-test",
        ])
        .output()
        .expect("run control delta add");
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("delta accepted"));

    let request = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("control request");
    assert_eq!(request["op"], "append_policy_delta");
    assert_eq!(request["target_id"], 4242);
    assert!(request["policy"].as_str().unwrap().contains("rule added"));
    assert_eq!(request["policy_ref"], "--delta-text[0]");
    assert_eq!(request["approved_by"], "reviewer");
    assert_eq!(request["approval_ref"], "ticket-7");
    assert_eq!(request["generated_by"], "cli-test");
    handle.join().expect("control server thread");
}

#[cfg(unix)]
#[test]
fn control_rule_commands_send_single_rule_contract_over_repo_control_socket() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = tmp.path().join("actplane.yaml");
    fs::write(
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
    .unwrap();
    let edit = tmp.path().join("edited-rule.ifc");
    fs::write(
        &edit,
        "rule noop:\n  notify exec \"git\" if COMMAND\n  because \"edited\"\n",
    )
    .unwrap();

    let socket_path = tmp.path().join("control.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    let state_dir = tmp.path().join(".actplane");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(
        state_dir.join("control.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "schema": "actplane.control.v1",
            "pid": std::process::id() as i32,
            "proc_start_time": null,
            "socket_path": socket_path,
            "project_dir": tmp.path(),
            "parent_pid": 1111,
            "parent_domain_id": 2222,
        }))
        .unwrap(),
    )
    .unwrap();

    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        for response in ["rule edited", "rule deleted", "rule queried"] {
            let (mut stream, _) = listener.accept().expect("accept control client");
            let mut line = String::new();
            std::io::BufReader::new(stream.try_clone().expect("clone stream"))
                .read_line(&mut line)
                .expect("read request");
            let request: serde_json::Value = serde_json::from_str(&line).expect("request JSON");
            tx.send(request).expect("send request");
            serde_json::to_writer(
                &mut stream,
                &serde_json::json!({ "ok": true, "text": response }),
            )
            .expect("write response");
            writeln!(stream).expect("write response newline");
        }
    });

    let common = [
        "--target-id",
        "4242",
        "--source-rule-uid",
        "rule:noop",
        "--expected-snapshot-id",
        "77",
        "--expected-rule-revision",
        "3",
        "--expected-rule-hash",
        "fnv1a64:0123456789abcdef",
    ];
    let edit_output = Command::new(actplane())
        .current_dir(tmp.path())
        .arg("--policy")
        .arg(&policy)
        .args(["control", "rule", "edit"])
        .args(common)
        .arg("--policy")
        .arg(&edit)
        .args([
            "--approved-by",
            "reviewer",
            "--approval-ref",
            "ticket-9",
            "--generated-by",
            "cli-test",
        ])
        .output()
        .expect("run control rule edit");
    assert!(
        edit_output.status.success(),
        "stderr: {}",
        stderr(&edit_output)
    );

    let delete_output = Command::new(actplane())
        .current_dir(tmp.path())
        .arg("--policy")
        .arg(&policy)
        .args(["control", "rule", "delete"])
        .args(common)
        .output()
        .expect("run control rule delete");
    assert!(
        delete_output.status.success(),
        "stderr: {}",
        stderr(&delete_output)
    );

    let query_output = Command::new(actplane())
        .current_dir(tmp.path())
        .arg("--policy")
        .arg(&policy)
        .args([
            "control",
            "rule",
            "query",
            "--target-id",
            "4242",
            "--snapshot-id",
            "77",
            "--source-rule-uid",
            "rule:noop",
        ])
        .output()
        .expect("run control rule query");
    assert!(
        query_output.status.success(),
        "stderr: {}",
        stderr(&query_output)
    );

    let edit_request = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("edit request");
    assert_eq!(edit_request["op"], "edit_policy_rule");
    assert_eq!(edit_request["target_id"], 4242);
    assert_eq!(edit_request["source_rule_uid"], "rule:noop");
    assert_eq!(edit_request["expected_snapshot_id"], 77);
    assert_eq!(edit_request["expected_rule_revision"], 3);
    assert_eq!(
        edit_request["expected_rule_hash"],
        "fnv1a64:0123456789abcdef"
    );
    assert!(
        edit_request["policy"]
            .as_str()
            .unwrap()
            .contains("rule noop")
    );
    assert_eq!(edit_request["approved_by"], "reviewer");
    assert_eq!(edit_request["approval_ref"], "ticket-9");
    assert_eq!(edit_request["generated_by"], "cli-test");

    let delete_request = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("delete request");
    assert_eq!(delete_request["op"], "delete_policy_rule");
    assert_eq!(delete_request["expected_rule_revision"], 3);
    assert!(delete_request.get("policy").is_none());

    let query_request = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("query request");
    assert_eq!(query_request["op"], "query_policy_rule");
    assert_eq!(query_request["snapshot_id"], 77);
    handle.join().expect("control server thread");
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}
