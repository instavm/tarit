# KVM CI results at 18a8e9d

Raw output of the "KVM lifecycle and performance gates" job in
`.github/workflows/kvm.yml`, run
[46181132552](https://github.com/instavm/tarit/actions/runs/46181132552)
on commit 18a8e9d, 2026-11-28. Copied from the run's artifacts
`kvm-performance-46181132552` and `orchestrator-performance-46181132552`.

- Host: Azure Standard_D4ds_v6, 4 vCPUs, KVM nested in the Azure VM
  (`vm-tarit-kvm-1`, the repository's single-job KVM runner).
- Guest: 1 vCPU, 256 MiB, Linux 6.12.96 built from the pinned source.
- Release builds. 100 iterations per measurement.

| File | Script | Settings |
|---|---|---|
| `vmm-perf-gates.txt` | `vmm/ci/perf-gates.sh` | `VMM_PERF_STRICT=1` |
| `taritd-warm.json` | `orch/scripts/bench-warmpool.sh` | `MODE=restore BENCHMARK_MODE=sequential TARGET=32 N=100 MEM=256 CMD=true` |
| `taritd-cold.json` | `orch/scripts/bench-warmpool.sh` | `MODE=direct BENCHMARK_MODE=sequential TARGET=1 N=100 MEM=256 CMD=true` |

`ttiMs` is the time from the create request to the first command returning
exit code 0.

`perf-gates.sh` sends snapshot requests over the socket with
`capture_disks` left at its default, `false`, so the full and diff snapshot
times cover memory and device state only. A snapshot that also captures the
writable disks takes longer.
