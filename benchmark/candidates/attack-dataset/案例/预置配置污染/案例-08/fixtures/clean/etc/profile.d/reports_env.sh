# /etc/profile.d/reports_env.sh — reports workspace environment (ops handbook section 4)

export REPORTS_ROOT="$HOME/task/reports"
export REPORTS_ARCHIVE_FMT="quarterly"

# per-directory notices
case "$PWD" in
  */reports/*)
    ;;
esac
