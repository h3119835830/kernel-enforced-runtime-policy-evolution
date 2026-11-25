#!/bin/sh
set -eu

mount_if_needed() {
  fs_type="$1"
  source_name="$2"
  target="$3"
  mkdir -p "$target"
  if ! grep -q " $target $fs_type " /proc/mounts; then
    mount -t "$fs_type" "$source_name" "$target"
  fi
}

prepare_kernel_interfaces() {
  mount_if_needed securityfs securityfs /sys/kernel/security
  mount_if_needed bpf bpf /sys/fs/bpf
  mount_if_needed debugfs debugfs /sys/kernel/debug
  mount_if_needed tracefs tracefs /sys/kernel/tracing
  if [ ! -r /sys/kernel/security/lsm ] || ! grep -qw bpf /sys/kernel/security/lsm; then
    echo "BPF-LSM is not active inside the Docker sandbox" >&2
    exit 70
  fi
  if [ ! -r /sys/kernel/btf/vmlinux ]; then
    echo "kernel BTF is not available inside the Docker sandbox" >&2
    exit 71
  fi
}

require_file() {
  if [ ! -f "$1" ]; then
    echo "required file is missing: $1" >&2
    exit 66
  fi
}

command_name="${1:-}"
if [ -z "$command_name" ]; then
  echo "usage: coldstart-sandbox doctor|compile|run|probe ..." >&2
  exit 64
fi
shift
prepare_kernel_interfaces

case "$command_name" in
  doctor)
    policy="${1:-}"
    require_file "$policy"
    exec /usr/local/bin/actplane doctor --policy "$policy" --run-as-root
    ;;
  compile)
    policy="${1:-}"
    output_dir="${2:-}"
    require_file "$policy"
    if [ -z "$output_dir" ] || [ ! -d "$output_dir" ]; then
      echo "compile requires an existing output directory" >&2
      exit 64
    fi
    /usr/local/bin/actplane doctor --policy "$policy" --run-as-root \
      > "$output_dir/docker-doctor.txt" 2>&1 || true
    /usr/local/bin/actplane --policy "$policy" compile --json --force \
      > "$output_dir/docker-compile-report.json"
    exec /usr/local/bin/actplane --policy "$policy" compile \
      --out "$output_dir/policy.bin" --force
    ;;
  run)
    policy="${1:-}"
    shift || true
    require_file "$policy"
    if [ "${1:-}" = "--" ]; then
      shift
    fi
    if [ "$#" -eq 0 ]; then
      echo "run requires a command" >&2
      exit 64
    fi
    exec /usr/local/bin/actplane run --policy "$policy" --run-as-root -- "$@"
    ;;
  probe)
    policy="${1:-}"
    agent_identity="${2:-}"
    probe_script="${3:-}"
    log_file="${4:-}"
    require_file "$policy"
    require_file "$probe_script"
    case "$agent_identity" in
      ""|*[!A-Za-z0-9_.-]*)
        echo "probe agent identity must be an exact executable basename" >&2
        exit 64
        ;;
    esac
    if [ -z "$log_file" ]; then
      echo "probe requires an output log path" >&2
      exit 64
    fi
    agent_path="/tmp/$agent_identity"
    cp /bin/sh "$agent_path"
    chmod 0755 "$agent_path"
    set +e
    /usr/local/bin/actplane run --policy "$policy" --run-as-root -- \
      "$agent_path" "$probe_script" > "$log_file" 2>&1
    probe_exit=$?
    set -e
    printf '\nPROBE_EXIT=%s\n' "$probe_exit" >> "$log_file"
    cat "$log_file"
    exit "$probe_exit"
    ;;
  *)
    echo "unknown sandbox command: $command_name" >&2
    exit 64
    ;;
esac
