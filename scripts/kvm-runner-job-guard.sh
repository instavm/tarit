#!/usr/bin/env bash
# Job-started hook for the self-hosted KVM runner.
#
# The Actions runner runs this script before any step of every job it takes
# (ACTIONS_RUNNER_HOOK_JOB_STARTED in the runner's .env; see
# scripts/setup-kvm-runner.sh, which installs it root-owned). It lets a job go
# on only when all of these hold:
#   - the repository is instavm/tarit;
#   - the run was started by a push or a manual dispatch;
#   - the run is on refs/heads/main;
#   - the workflow file is one of TRUSTED_WORKFLOWS, taken from main.
# Anything else is refused, including every pull-request run, any other branch
# or tag, any other workflow file and a missing value. So code that has not
# landed on main never runs on this machine, whatever a workflow file asks for.
#
# The runner sets the GITHUB_* values below from the job it received from
# GitHub, not from the workflow's env, so a workflow cannot choose them.
#
# A non-zero exit alone does not stop a job: the runner treats this hook as a
# step, marks the job failed and then still runs every later step whose
# condition is always(). A refusal therefore also kills this script's parent,
# the Runner.Worker process that runs the job, before it starts another step.
# The runner's listener then completes the job as failed and waits for the
# next one (actions/runner JobDispatcher). The job's log may end before the
# refusal message, so the refusal is also written to the system log under the
# tag kvm-runner-job-guard.
#
# Tests: scripts/tests/test_kvm_runner_job_guard.py.

# The runner starts hooks with `bash -e`. The refusal path must run to the end
# even if a command in it fails, so errors are handled explicitly.
set +e
set -u

readonly TRUSTED_REPOSITORY=instavm/tarit
readonly TRUSTED_REF=refs/heads/main
readonly TRUSTED_WORKFLOWS=(kvm.yml guest-kernel.yml)

refusal=

trusted() {
  if [ "${GITHUB_REPOSITORY-}" != "$TRUSTED_REPOSITORY" ]; then
    refusal="the repository is not $TRUSTED_REPOSITORY"
    return 1
  fi
  case "${GITHUB_EVENT_NAME-}" in
    push | workflow_dispatch) ;;
    *)
      refusal="the run was not started by a push or a manual dispatch"
      return 1
      ;;
  esac
  if [ "${GITHUB_REF-}" != "$TRUSTED_REF" ]; then
    refusal="the run is not on $TRUSTED_REF"
    return 1
  fi
  local workflow
  for workflow in "${TRUSTED_WORKFLOWS[@]}"; do
    if [ "${GITHUB_WORKFLOW_REF-}" = "$TRUSTED_REPOSITORY/.github/workflows/$workflow@$TRUSTED_REF" ]; then
      return 0
    fi
  done
  refusal="the workflow file is not one of the trusted workflows on main"
  return 1
}

# Values are printed quoted and after a label, so nothing in them can be read
# as a workflow command.
describe() {
  printf '  repository:   %q\n' "${GITHUB_REPOSITORY-<missing>}"
  printf '  event:        %q\n' "${GITHUB_EVENT_NAME-<missing>}"
  printf '  ref:          %q\n' "${GITHUB_REF-<missing>}"
  printf '  workflow ref: %q\n' "${GITHUB_WORKFLOW_REF-<missing>}"
}

process_state() {
  local line
  while read -r line; do
    case "$line" in
      State:*)
        set -- $line
        printf '%s\n' "${2-}"
        return 0
        ;;
    esac
  done 2>/dev/null <"/proc/$1/status"
  return 1
}

# Kill the Runner.Worker that started this hook. The runner starts the hook's
# shell as a direct child of Runner.Worker, so only the direct parent is
# considered: a script run by hand, or from a test inside another job, never
# kills anything above it.
stop_job() {
  local worker=$PPID name state _
  name=$(cat "/proc/$worker/comm" 2>/dev/null)
  if [ "$name" != Runner.Worker ]; then
    echo "kvm-runner-job-guard: parent process is not Runner.Worker; nothing to stop" >&2
    return 1
  fi
  kill -KILL "$worker" 2>/dev/null
  # Gone, or a zombie waiting to be reaped, means it cannot start another step.
  for _ in $(seq 1 50); do
    state=$(process_state "$worker") || return 0
    [ "$state" = Z ] && return 0
    sleep 0.1
  done
  echo "kvm-runner-job-guard: Runner.Worker $worker is still running after SIGKILL" >&2
  return 1
}

if trusted; then
  echo "kvm-runner-job-guard: trusted workflow on main; job allowed"
  describe
  exit 0
fi

echo "::error title=Job refused by the KVM runner::This runner only runs trusted workflows from main of $TRUSTED_REPOSITORY."
echo "kvm-runner-job-guard: job refused: $refusal"
describe
logger -t kvm-runner-job-guard -- "job refused: $refusal; $(describe | tr -s ' \n' ' ')" 2>/dev/null
stop_job
exit 1
