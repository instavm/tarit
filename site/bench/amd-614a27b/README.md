# Bare-metal results at 614a27b

The benchmark steps of the "KVM lifecycle and performance gates" job in
`.github/workflows/kvm.yml`, run on a bare-metal host at commit 614a27b,
2026-12-02.

- Host: AMD Ryzen 5 5600G (6 cores), 15 GiB, NVMe, Linux 6.8.
- Guest: 1 vCPU, 256 MiB, Linux 6.12.96 built from the pinned source.
- Release builds. 100 iterations per measurement.

| File | Script | Settings |
|---|---|---|
| `vmm-perf-gates.txt` | `vmm/ci/perf-gates.sh` | `VMM_PERF_STRICT=1` |
| `taritd-warm.json` | `orch/scripts/bench-warmpool.sh` | `MODE=restore BENCHMARK_MODE=sequential TARGET=32 N=100 MEM=256 CMD=true` |
| `taritd-cold.json` | `orch/scripts/bench-warmpool.sh` | `MODE=direct BENCHMARK_MODE=sequential TARGET=1 N=100 MEM=256 CMD=true` |

`ttiMs` is the time from the create request to the first command returning
exit code 0. Snapshot times cover memory and device state; the benchmark does
not capture disks.
