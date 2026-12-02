# Bare-metal results at 614a27b

The benchmark steps of the "KVM lifecycle and performance gates" job in
`.github/workflows/kvm.yml`, run by hand on a bare-metal host at commit
614a27b, 2026-12-02. CI runs the same steps on an Azure VM with nested KVM;
those results are in [`../kvm-18a8e9d/`](../kvm-18a8e9d/README.md).

- Host: AMD Ryzen 5 5600G (6 cores, 12 threads), 15 GiB RAM, no hypervisor.
  Ubuntu 22.04, Linux 6.8.0-149. cpufreq driver `amd-pstate-epp`, governor
  `powersave` (the Ubuntu default; it still boosts). Load average 0.3 at the
  start. An idle `llama-server` process was running.
- Disk: WD PC SN740 512 GB NVMe, ext4, 97% full. `/tmp` and `/var/tmp` are on it.
- Guest: 1 vCPU, 256 MiB. Linux 6.12.96 built on this host from the pinned
  source with `vmm/guest/build-minimal-kernel.sh` (sha256 `3d792b13…`; the
  release artifact is `07869221…`). Root disk from `scripts/setup-guest.sh`
  (`ubuntu:22.04` plus the runtime tools).
- Binaries built as a regular user with `cargo build --release --locked`
  (`vmm` with `--features boot`; `taritd` and `tarit-bench`). The benchmarks
  ran as root, as in CI. 100 iterations per measurement.

| File | What it is |
|---|---|
| `run-bench.sh` | The script that produced the files below |
| `run-output.txt` | Its full output: host details, guest disk setup, every step |
| `taritd-cold.json` | `orch/scripts/bench-warmpool.sh`, `MODE=direct BENCHMARK_MODE=sequential TARGET=1 N=100 MEM=256 CMD=true` |
| `taritd-warm.json` | `orch/scripts/bench-warmpool.sh`, `MODE=restore BENCHMARK_MODE=sequential TARGET=32 N=100 MEM=256 CMD=true` |
| `vmm-perf-gates.txt` | `vmm/ci/perf-gates.sh`, `VMM_PERF_STRICT=1` |
| `diag.sh`, `vmm-perf-gates-diag.txt` | Two more runs of `perf-gates.sh`: one as before, one with `TMPDIR` on tmpfs |

`ttiMs` is the time from the create request to the first command returning
exit code 0.

## Snapshot and suspend tails

In `vmm-perf-gates.txt` the full-snapshot p99 (410 ms) and suspend p99
(540 ms) are over the gate ceiling of 350 ms, so the strict run exits 1. The
medians are 88 ms and 182 ms.

Both operations write a file under `TMPDIR` and call `fsync` before they
return. The diagnostic run in `vmm-perf-gates-diag.txt` repeats the gates on
the same disk (full snapshot p99 162 ms, suspend p99 414 ms) and then with
`TMPDIR` on tmpfs, where every gate passes: full snapshot 26 ms and suspend
176 ms at p99. The tails come from `fsync` on this host's disk. The tmpfs run
is a diagnostic only; it is not a configuration to deploy with.

`perf-gates.sh` sends snapshot requests with `capture_disks` left at
`false`, so the snapshot times cover memory and device state only.

## Changes from what ran

The scripts wrote `results/run.log` and `results/diag/diag.log`; they are
stored here as `run-output.txt` and `vmm-perf-gates-diag.txt`. The host's
name is replaced with `bench-host` in the output files. In the two
scripts, the user name that owns the results is taken from `SUDO_USER`
instead of being written in.
