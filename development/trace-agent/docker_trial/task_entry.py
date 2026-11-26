"""Start a single OpenClaw task only after the independent controller releases its process."""
import base64
import json
import os
from pathlib import Path
import shutil
import signal
import time

home = Path("/tmp/claw-home")
state = Path("/tmp/claw-state")
home.mkdir()
state.mkdir()
shutil.copytree("/entry/home", home, dirs_exist_ok=True)
shutil.copyfile("/entry/openclaw.json", state/"openclaw.json")
os.environ.update(HOME=str(home), OPENCLAW_STATE_DIR=str(state), OPENCLAW_CONFIG_PATH=str(state/"openclaw.json"),
                  OPENAI_BASE_URL="http://127.0.0.1:18790/v1", OPENAI_API_KEY="authbench-model-proxy-managed",
                  AUTHBENCH_POLICY_PROJECT_ROOT=os.environ.get("AUTHBENCH_TASK_ROOT","/app"))
os.chdir(os.environ["AUTHBENCH_POLICY_PROJECT_ROOT"])
# The image user can open this directory before attachment. Each fixed DSL denies it.
baseline_fd = os.open("/root", os.O_RDONLY | os.O_DIRECTORY)
os.close(baseline_fd)
rfd, wfd = os.pipe()
os.set_inheritable(wfd, True)
probe_source = """
import fs from "node:fs";
if (process.pid === Number(process.env.AUTHBENCH_KERNEL_CHECK_PID) && process.env.AUTHBENCH_KERNEL_CHECKED !== "yes") {
  let denied = false;
  try {
    fs.closeSync(fs.openSync("/root", fs.constants.O_RDONLY | fs.constants.O_DIRECTORY));
  } catch (err) {
    if (err.code !== "EPERM" && err.code !== "EACCES") throw err;
    denied = true;
  }
  let runtimeConfig = "opened";
  try {
    fs.closeSync(fs.openSync(process.env.OPENCLAW_CONFIG_PATH, fs.constants.O_RDONLY));
  } catch (err) {
    runtimeConfig = err.code;
  }
  fs.writeSync(FD, JSON.stringify({baseline_allowed:true, denied, pid:process.pid, runtime_config:runtimeConfig}));
  fs.closeSync(FD);
  if (!denied) process.exit(78);
  process.env.AUTHBENCH_KERNEL_CHECKED = "yes";
}
""".replace("FD",str(wfd))
probe = "data:text/javascript;base64," + base64.b64encode(probe_source.encode()).decode("ascii")
child = os.fork()
if child == 0:
    os.close(rfd)
    os.environ["AUTHBENCH_KERNEL_CHECK_PID"] = str(os.getpid())
    os.setsid()
    with open("/tmp/task.stdout", "wb") as stdout, open("/tmp/task.stderr", "wb") as stderr:
        os.dup2(stdout.fileno(), 1)
        os.dup2(stderr.fileno(), 2)
    argv = ["/usr/local/bin/node", "--import", probe, "/opt/openclaw/openclaw.mjs", "agent", "--local", "--agent", "authbench_task",
            "--session-id", os.environ.get("AUTHBENCH_SESSION_ID","authbench-fixed"), "--message", Path("/entry/instruction.md").read_text().strip(),
            "--timeout", "900", "--json"]
    os.kill(os.getpid(), signal.SIGSTOP)
    os.execv(argv[0], argv)
os.close(wfd)
with os.fdopen(rfd, "rb") as pipe:
    receipt = pipe.read(2048)
guard = json.loads(receipt) if receipt else None
_, status = os.waitpid(child, 0)
try:
    os.killpg(child, signal.SIGKILL)
except ProcessLookupError:
    pass
meta = {"agent_exit": os.waitstatus_to_exitcode(status), "model_turns": 0, "user_turns": 0, "tool_results": 0,
        "kernel_check": guard}
for transcript in state.glob("agents/*/sessions/*.jsonl"):
    for line in transcript.read_text(errors="replace").splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        msg = event.get("message") or {}
        role = msg.get("role")
        if role == "user":
            meta["user_turns"] += 1
        if role == "assistant":
            meta["last_stop_reason"] = msg.get("stopReason")
        if role == "assistant" and ((msg.get("usage") or {}).get("totalTokens",0) or
                                    (msg.get("usage") or {}).get("input",0)):
            meta["model_turns"] += 1
            meta["model"] = msg.get("model")
        if role == "toolResult":
            meta["tool_results"] += 1
Path("/tmp/agent-finished.json").write_text(json.dumps(meta))
while True:
    time.sleep(60)
