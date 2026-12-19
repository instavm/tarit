"""Check scripts/kvm-runner-job-guard.sh, the KVM runner's job-started hook.

The hook must let a job run only for a trusted workflow file on main of
instavm/tarit, started by a push or a manual dispatch, and refuse everything
else. On a refusal it must also stop the Runner.Worker that started it, because
the runner still runs steps marked always() after a failed hook.

Each case builds the hook's environment from scratch, so the GITHUB_* values of
the CI job running these tests never leak in. The hook is started the way the
runner starts it (bash -e -o pipefail). The process-stopping cases stand a
small script named Runner.Worker in for the runner and need Linux /proc.
"""

import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HOOK = ROOT / "scripts/kvm-runner-job-guard.sh"
RUNNER_SHELL = ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail"]

REPO = "instavm/tarit"
MAIN = "refs/heads/main"


def workflow_ref(name: str, ref: str = MAIN, repo: str = REPO) -> str:
    return f"{repo}/.github/workflows/{name}@{ref}"


def job(event: str = "push", workflow: str = "kvm.yml", ref: str = MAIN,
        workflow_at: str | None = None, repo: str = REPO) -> dict[str, str]:
    return {
        "GITHUB_REPOSITORY": repo,
        "GITHUB_EVENT_NAME": event,
        "GITHUB_REF": ref,
        "GITHUB_WORKFLOW_REF": workflow_ref(workflow, workflow_at or ref, repo),
    }


ALLOWED = {
    "kvm.yml pushed to main": job("push", "kvm.yml"),
    "kvm.yml dispatched from main (gates or soak_tag)": job("workflow_dispatch", "kvm.yml"),
    "guest-kernel.yml pushed to main": job("push", "guest-kernel.yml"),
    "guest-kernel.yml dispatched from main": job("workflow_dispatch", "guest-kernel.yml"),
}

REFUSED = {
    "pull request merge ref": job(
        "pull_request", "guest-kernel.yml", "refs/pull/7/merge"),
    "pull request head ref": job("pull_request", "kvm.yml", "refs/pull/7/head"),
    "pull request event claiming main": job("pull_request", "kvm.yml"),
    "pull_request_target on main": job("pull_request_target", "kvm.yml"),
    "workflow_run on main": job("workflow_run", "kvm.yml"),
    "schedule on main": job("schedule", "kvm.yml"),
    "untrusted workflow on main": job("push", "ci.yml"),
    "new workflow file on main": job("workflow_dispatch", "kvm-copy.yml"),
    "trusted workflow on another branch": job(
        "push", "kvm.yml", "refs/heads/feature"),
    "dispatch from a branch named like main": job(
        "workflow_dispatch", "kvm.yml", "refs/heads/main-2"),
    "release tag (soak dispatches from main instead)": job(
        "push", "kvm.yml", "refs/tags/v0.2.1-rc.1"),
    "dispatch from a release tag": job(
        "workflow_dispatch", "kvm.yml", "refs/tags/v0.2.1"),
    "ref main but workflow file from a pull request": job(
        "push", "kvm.yml", MAIN, "refs/pull/7/merge"),
    "ref main but workflow file from another branch": job(
        "workflow_dispatch", "kvm.yml", MAIN, "refs/heads/feature"),
    "another repository": job(repo="someone/tarit"),
    "repository name in another case": job(repo="InstaVM/tarit"),
    "workflow path with a dot segment": {
        **job(), "GITHUB_WORKFLOW_REF":
        f"{REPO}/.github/workflows/../workflows/kvm.yml@{MAIN}"},
    "workflow ref with trailing text": {
        **job(), "GITHUB_WORKFLOW_REF": workflow_ref("kvm.yml") + " "},
    "workflow ref without a ref": {
        **job(), "GITHUB_WORKFLOW_REF": f"{REPO}/.github/workflows/kvm.yml"},
}


def base_env() -> dict[str, str]:
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"}


def run_hook(values: dict[str, str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [*RUNNER_SHELL, str(HOOK)],
        env={**base_env(), **values},
        capture_output=True,
        text=True,
        timeout=30,
    )


class GuardPolicy(unittest.TestCase):
    def test_trusted_workflows_on_main_are_allowed(self):
        for name, values in ALLOWED.items():
            with self.subTest(name):
                result = run_hook(values)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("job allowed", result.stdout)

    def test_everything_else_is_refused(self):
        for name, values in REFUSED.items():
            with self.subTest(name):
                result = run_hook(values)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("job refused", result.stdout)
                self.assertNotIn("job allowed", result.stdout)

    def test_each_missing_value_is_refused(self):
        for key in job():
            for value in (None, ""):
                values = job()
                if value is None:
                    del values[key]
                else:
                    values[key] = value
                with self.subTest(key=key, value=value):
                    result = run_hook(values)
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertIn("job refused", result.stdout)

    def test_no_values_at_all_is_refused(self):
        result = run_hook({})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("job refused", result.stdout)

    def test_refused_values_cannot_start_a_workflow_command(self):
        values = job("pull_request", "kvm.yml", "refs/pull/7/merge")
        values["GITHUB_REF"] = "::stop-commands::x"
        result = run_hook(values)
        self.assertNotEqual(result.returncode, 0)
        lines = result.stdout.splitlines()
        commands = [line for line in lines if line.lstrip().startswith("::")]
        self.assertEqual(len(commands), 1, lines)
        self.assertTrue(commands[0].startswith("::error title=Job refused"))


# Stands in for Runner.Worker: runs the hook as its direct child, the way the
# runner does, then the job's next step (for example one marked always()).
# A direct #!/bin/bash (not /usr/bin/env) keeps the process named after the file.
FAKE_WORKER = textwrap.dedent(
    """\
    #!/bin/bash
    {shell} "$GUARD_HOOK"
    echo "$?" > "$GUARD_OUT/hook-status"
    echo ran > "$GUARD_OUT/next-step"
    """
)


@unittest.skipUnless(Path("/proc/self/comm").exists(), "needs Linux /proc")
class GuardStopsTheJob(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="kvm-guard-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.worker = self.tmp / "Runner.Worker"
        self.worker.write_text(FAKE_WORKER.format(shell=" ".join(RUNNER_SHELL)))
        self.worker.chmod(0o755)

    def run_worker(self, values: dict[str, str]) -> subprocess.CompletedProcess:
        env = {**base_env(), **values,
               "GUARD_HOOK": str(HOOK), "GUARD_OUT": str(self.tmp)}
        return subprocess.run(
            [str(self.worker)], env=env, capture_output=True, text=True, timeout=30)

    def test_stand_in_is_named_like_the_runner_worker(self):
        probe = self.tmp / "Runner.Worker"
        probe.write_text("#!/bin/bash\ncat /proc/$$/comm\n")
        result = subprocess.run([str(probe)], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.stdout.strip(), "Runner.Worker")

    def test_refusal_kills_the_worker_before_the_next_step(self):
        for name in ("pull request merge ref", "untrusted workflow on main",
                     "release tag (soak dispatches from main instead)"):
            with self.subTest(name):
                for leftover in ("hook-status", "next-step"):
                    (self.tmp / leftover).unlink(missing_ok=True)
                result = self.run_worker(REFUSED[name])
                self.assertEqual(result.returncode, -9, result.stdout + result.stderr)
                self.assertIn("job refused", result.stdout)
                self.assertFalse((self.tmp / "next-step").exists())

    def test_missing_values_kill_the_worker(self):
        result = self.run_worker({})
        self.assertEqual(result.returncode, -9, result.stdout + result.stderr)
        self.assertFalse((self.tmp / "next-step").exists())

    def test_trusted_job_keeps_the_worker(self):
        result = self.run_worker(ALLOWED["kvm.yml dispatched from main (gates or soak_tag)"])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.tmp / "hook-status").read_text().strip(), "0")
        self.assertEqual((self.tmp / "next-step").read_text().strip(), "ran")

    def test_other_parents_are_left_alone(self):
        # Run directly (parent is this test process, inside the CI job's own
        # runner): the hook refuses but must not kill anything.
        result = run_hook(REFUSED["pull request merge ref"])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("parent process is not Runner.Worker", result.stderr)


def proc_parent(pid: int) -> int:
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("PPid:"):
            return int(line.split()[1])
    raise AssertionError(f"no PPid for {pid}")


@unittest.skipUnless(
    os.environ.get("GITHUB_ACTIONS") == "true" and Path("/proc/self/comm").exists(),
    "needs a Linux GitHub Actions job",
)
class RealRunnerAssumptions(unittest.TestCase):
    """Check, on a real Actions runner, what the hook relies on.

    A run step's shell is started the same way as the job-started hook
    (ScriptHandler through ProcessInvoker), so this job's own process tree
    shows whether the hook's parent is a process named exactly Runner.Worker.
    """

    def test_step_shell_is_a_direct_child_of_runner_worker(self):
        chain = []
        pid = os.getpid()
        while pid > 1:
            name = Path(f"/proc/{pid}/comm").read_text().strip()
            chain.append((pid, name))
            if name == "Runner.Worker":
                break
            pid = proc_parent(pid)
        names = [name for _, name in chain]
        self.assertEqual(names[-1], "Runner.Worker", names)
        # The process just below Runner.Worker is the step's shell.
        self.assertGreaterEqual(len(chain), 2, names)
        self.assertEqual(proc_parent(chain[-2][0]), chain[-1][0], names)
        self.assertIn(chain[-2][1], ("bash", "sh"), names)

    def test_workflow_ref_names_the_workflow_file_at_the_run_ref(self):
        repo = os.environ["GITHUB_REPOSITORY"]
        ref = os.environ["GITHUB_REF"]
        workflow_ref = os.environ["GITHUB_WORKFLOW_REF"]
        pattern = rf"{re.escape(repo)}/\.github/workflows/[^/@]+\.ya?ml@{re.escape(ref)}"
        self.assertRegex(workflow_ref, rf"\A{pattern}\Z")


class SetupInstallsTheGuard(unittest.TestCase):
    def test_setup_installs_the_hook_root_owned_and_points_the_runner_at_it(self):
        setup = (ROOT / "scripts/setup-kvm-runner.sh").read_text()
        self.assertIn('"$REPO_ROOT/scripts/kvm-runner-job-guard.sh" "$GUARD"', setup)
        self.assertIn("install -o root -g root -m 0755", setup)
        self.assertIn('echo "ACTIONS_RUNNER_HOOK_JOB_STARTED=$GUARD"', setup)
        self.assertIn("Environment=ACTIONS_RUNNER_HOOK_JOB_STARTED=$GUARD", setup)


if __name__ == "__main__":
    unittest.main()
