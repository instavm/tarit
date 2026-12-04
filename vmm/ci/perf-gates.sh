#!/usr/bin/env bash
# Hardware-backed lifecycle performance regression gate.
#
# Runs a bounded number of successful end-to-end lifecycle iterations and
# reports median/p95/p99. Invalid API responses, missing artifacts, failed
# ownership transfer, and zero/missing samples always fail. Threshold
# regressions fail when VMM_PERF_STRICT=1.
#
# Resume diagnostics (on by default, VMM_PERF_DIAG=0 disables) add one
# "resume-diag" line per iteration and "resume-diag-summary" lines before the
# results table: RPC split, exec route and connection, guest START/EXIT
# timing, vsock pump wake reasons, and VMM fault/read deltas from the suspend
# reply to the exec reply. They enable only the VMM's `vmm_perf_diag` debug
# log target and never change a sample or the pass/fail result.
set -euo pipefail

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
export VMM="${VMM:-$SCRIPT_DIR/../target/release/vmm}"
export KERNEL="${KERNEL:-/tmp/vmlinux.minimal}"
export ROOTFS="${ROOTFS:-/tmp/vsock-rootfs.ext4}"

exec python3 - <<'PY'
import ctypes
import json
import math
import os
import socket
import stat
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

MAX_FRAME = 16 * 1024 * 1024
CMDLINE = (
    "console=ttyS0 quiet loglevel=0 reboot=k panic=-1 nomodule "
    "i8042.noaux swiotlb=noforce random.trust_cpu=on nokaslr pci=off "
    "root=/dev/vda rw init=/usr/sbin/vmm-agent"
)


class InvalidRun(RuntimeError):
    pass


class StatxTimestamp(ctypes.Structure):
    _fields_ = [
        ("seconds", ctypes.c_int64),
        ("nanoseconds", ctypes.c_uint32),
        ("reserved", ctypes.c_int32),
    ]


class Statx(ctypes.Structure):
    _fields_ = [
        ("mask", ctypes.c_uint32),
        ("block_size", ctypes.c_uint32),
        ("attributes", ctypes.c_uint64),
        ("links", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("gid", ctypes.c_uint32),
        ("mode", ctypes.c_uint16),
        ("spare0", ctypes.c_uint16),
        ("inode", ctypes.c_uint64),
        ("size", ctypes.c_uint64),
        ("blocks", ctypes.c_uint64),
        ("attributes_mask", ctypes.c_uint64),
        ("atime", StatxTimestamp),
        ("birth_time", StatxTimestamp),
        ("ctime", StatxTimestamp),
        ("mtime", StatxTimestamp),
        ("rdev_major", ctypes.c_uint32),
        ("rdev_minor", ctypes.c_uint32),
        ("dev_major", ctypes.c_uint32),
        ("dev_minor", ctypes.c_uint32),
        ("mount_id", ctypes.c_uint64),
        ("dio_mem_align", ctypes.c_uint32),
        ("dio_offset_align", ctypes.c_uint32),
        ("spare3", ctypes.c_uint64 * 12),
    ]


def positive_int(name, default, *, minimum=1, maximum=None):
    raw = os.environ.get(name, str(default))
    try:
        value = int(raw)
    except ValueError as error:
        raise InvalidRun(f"{name} must be an integer, got {raw!r}") from error
    if value < minimum or (maximum is not None and value > maximum):
        bound = f" and <= {maximum}" if maximum is not None else ""
        raise InvalidRun(f"{name} must be >= {minimum}{bound}, got {value}")
    return value


def scratch_identity(path):
    # Rust's Metadata::created() is backed by Linux statx birth time. Capture
    # the same fields so ReleaseScratch transfers the exact artifact identity,
    # not merely a path that could have been replaced.
    statx = getattr(ctypes.CDLL(None, use_errno=True), "statx", None)
    if statx is None:
        raise InvalidRun("libc statx is required for scratch ownership transfer")
    statx.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_uint,
        ctypes.POINTER(Statx),
    ]
    statx.restype = ctypes.c_int
    result = Statx()
    at_fdcwd = -100
    at_symlink_nofollow = 0x100
    statx_basic_stats = 0x7FF
    statx_birth_time = 0x800
    rc = statx(
        at_fdcwd,
        os.fsencode(path),
        at_symlink_nofollow,
        statx_basic_stats | statx_birth_time,
        ctypes.byref(result),
    )
    if rc != 0:
        error_number = ctypes.get_errno()
        raise InvalidRun(f"statx {path}: {os.strerror(error_number)}")
    if not stat.S_ISREG(result.mode):
        raise InvalidRun(f"snapshot is not a regular file: {path}")
    created_secs = None
    created_nanos = None
    if result.mask & statx_birth_time:
        created_secs = result.birth_time.seconds
        created_nanos = result.birth_time.nanoseconds
    identity = {
        "device": os.makedev(result.dev_major, result.dev_minor),
        "inode": result.inode,
        "created_secs": created_secs,
        "created_nanos": created_nanos,
    }
    return identity


# A p99 gate needs at least 100 observations; with fewer samples, nearest-rank
# p99 is only another spelling of "maximum" and is too noisy to compare runs.
ITERATIONS = positive_int("VMM_PERF_ITERATIONS", 100, minimum=100, maximum=500)
EXEC_DEADLINE_S = positive_int("VMM_PERF_EXEC_DEADLINE_S", 30, maximum=60)
STRICT = os.environ.get("VMM_PERF_STRICT", "0") == "1"
CEILINGS = {
    "cold create -> first exec": positive_int("MAX_COLD_EXEC_MS", 700),
    "snapshot (full)": positive_int("MAX_SNAPSHOT_MS", 350),
    "snapshot (diff)": positive_int("MAX_DIFF_MS", 80),
    "restore -> first exec": positive_int("MAX_RESTORE_EXEC_MS", 700),
    "suspend": positive_int("MAX_SUSPEND_MS", 350),
    "resume -> first exec": positive_int("MAX_RESUME_EXEC_MS", 250),
    "suspend -> resume -> first exec": positive_int(
        "MAX_SUSPEND_RESUME_EXEC_MS", 600
    ),
    "VMM RSS": positive_int("MAX_RSS_KB", 131072),
}

VMM = Path(os.environ["VMM"])
KERNEL = Path(os.environ["KERNEL"])
ROOTFS = Path(os.environ["ROOTFS"])
for path in (VMM, KERNEL, ROOTFS):
    if not path.is_file():
        raise InvalidRun(f"required file missing: {path}")
if not os.access(VMM, os.X_OK):
    raise InvalidRun(f"VMM is not executable: {VMM}")


def recv_exact(sock, length):
    chunks = []
    remaining = length
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise InvalidRun(
                f"control socket closed with {remaining} response bytes outstanding"
            )
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def frame(sock_path, request):
    body = json.dumps(request, separators=(",", ":")).encode()
    if len(body) > MAX_FRAME:
        raise InvalidRun(f"request frame is too large: {len(body)}")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(60)
        client.connect(os.fspath(sock_path))
        client.sendall(struct.pack(">I", len(body)) + body)
        response_len = struct.unpack(">I", recv_exact(client, 4))[0]
        if response_len > MAX_FRAME:
            raise InvalidRun(f"response frame is too large: {response_len}")
        raw = recv_exact(client, response_len)
    try:
        response = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise InvalidRun(f"malformed API response: {raw!r}") from error
    if not isinstance(response, dict) or not isinstance(response.get("status"), str):
        raise InvalidRun(f"API response has no string status: {response!r}")
    return response


def expect(sock_path, request, expected, label):
    response = frame(sock_path, request)
    if response["status"] != expected:
        raise InvalidRun(
            f"{label} expected status={expected!r}, got {response!r}"
        )
    return response


def elapsed_ms(start_ns):
    elapsed = time.monotonic_ns() - start_ns
    if elapsed <= 0:
        raise InvalidRun("monotonic clock returned a non-positive duration")
    # Round a successful sub-millisecond operation up to 1 ms. A zero sample
    # is reserved for an invalid/missing measurement and is always rejected.
    return max(1, math.ceil(elapsed / 1_000_000))


def wait_first_exec(sock_path, start_ns, command="true", diag=None):
    # `diag`, when a dict, receives per-attempt details for the diagnostic
    # line. Only monotonic_ns() calls run inside the measured window; the dict
    # is filled after the sample has been taken.
    deadline = time.monotonic() + EXEC_DEADLINE_S
    while time.monotonic() < deadline:
        attempt_start = time.monotonic_ns() if diag is not None else 0
        response = frame(
            sock_path,
            {"op": "exec", "command": command, "timeout_ms": 1_000},
        )
        attempt_end = time.monotonic_ns() if diag is not None else 0
        if response["status"] == "exec":
            if response.get("exit_code") != 0:
                raise InvalidRun(
                    f"first exec completed unsuccessfully: {response!r}"
                )
            sample = elapsed_ms(start_ns)
            if diag is not None:
                diag.setdefault("attempt_rpc_ns", []).append(attempt_end - attempt_start)
                diag["exec_rpc_ns"] = attempt_end - attempt_start
                diag["exec_reply_ns"] = attempt_end
                diag["vmm_duration_ms"] = response.get("duration_ms")
            return sample
        if response["status"] != "err":
            raise InvalidRun(f"exec readiness probe returned {response!r}")
        if diag is not None:
            diag.setdefault("attempt_rpc_ns", []).append(attempt_end - attempt_start)
            diag["last_err"] = str(response.get("msg", response))
        time.sleep(0.015)
    raise InvalidRun(f"first exec did not succeed within {EXEC_DEADLINE_S}s")


def exec_success(sock_path, command, label):
    response = expect(
        sock_path,
        {"op": "exec", "command": command, "timeout_ms": 5_000},
        "exec",
        label,
    )
    if response.get("exit_code") != 0:
        raise InvalidRun(f"{label} completed unsuccessfully: {response!r}")
    return response


def read_rss_kb(pid):
    status_path = Path(f"/proc/{pid}/status")
    try:
        for line in status_path.read_text().splitlines():
            if line.startswith("VmRSS:"):
                value = int(line.split()[1])
                if value <= 0:
                    break
                return value
    except (OSError, ValueError) as error:
        raise InvalidRun(f"could not read VMM RSS from {status_path}: {error}") from error
    raise InvalidRun(f"VMM RSS is missing or zero in {status_path}")


def unlink_owned_snapshot(path, device, inode):
    try:
        current = os.stat(path, follow_symlinks=False)
        if not stat.S_ISREG(current.st_mode) or (current.st_dev, current.st_ino) != (
            device,
            inode,
        ):
            raise InvalidRun(f"refusing to unlink replaced snapshot: {path}")
        os.unlink(path)
    except FileNotFoundError as error:
        raise InvalidRun(f"owned snapshot disappeared before cleanup: {path}") from error
    except OSError as error:
        raise InvalidRun(f"could not remove owned snapshot {path}: {error}") from error


def percentile(sorted_values, fraction):
    # Nearest-rank percentile. The default 100 samples makes p99 a real tail
    # observation instead of silently presenting a tiny-sample maximum as p99.
    return sorted_values[max(0, math.ceil(fraction * len(sorted_values)) - 1)]


def summarize(values):
    if len(values) != ITERATIONS or any(
        not isinstance(value, int) or value <= 0 for value in values
    ):
        raise InvalidRun(
            f"missing/zero samples: expected {ITERATIONS}, got {values!r}"
        )
    ordered = sorted(values)
    return {
        "median": statistics.median(ordered),
        "p95": percentile(ordered, 0.95),
        "p99": percentile(ordered, 0.99),
    }


def fmt_number(value):
    return str(int(value)) if float(value).is_integer() else f"{value:.1f}"


def create_request(rootfs, overlay):
    return {
        "op": "create",
        "config": {
            "kernel": {
                "path": str(KERNEL),
                "cmdline": CMDLINE,
                "initramfs": None,
            },
            "memory": {"size_mib": 256},
            "vcpus": {"count": 1},
            "volumes": [
                {
                    "path": str(rootfs),
                    "read_only": False,
                    "overlay": str(overlay),
                }
            ],
            "net": [],
        },
    }


# Resume diagnostics. Lines are added to the output; nothing here changes a
# sample, a ceiling or the pass/fail decision, and a diagnostic failure is
# printed rather than raised. VMM_PERF_DIAG=0 turns them off.
DIAG = os.environ.get("VMM_PERF_DIAG", "1") != "0"
DIAG_MARK = "perfdiag "
# env_logger prints "[<time> DEBUG vmm_perf_diag] perfdiag ...".
DIAG_LOG_LINE = " vmm_perf_diag] perfdiag "


def diag_print(text):
    # A diagnostic line that cannot be printed is dropped, never raised.
    try:
        print(text)
    except (OSError, ValueError):
        pass
DIAG_RUST_LOG = "error,vmm_perf_diag=debug"


class DiagLog:
    """Incremental reader of the VMM's opt-in `perfdiag` log lines."""

    def __init__(self, path):
        self.path = path
        self.offset = 0
        self.partial = b""

    def read(self):
        with open(self.path, "rb") as handle:
            handle.seek(self.offset)
            data = handle.read()
        self.offset += len(data)
        lines = (self.partial + data).split(b"\n")
        self.partial = lines.pop()
        records = []
        for raw in lines:
            records.extend(parse_diag_line(raw.decode(errors="replace")))
        return records


def parse_diag_line(text):
    index = text.find(DIAG_MARK)
    if index < 0:
        return []
    parts = text[index + len(DIAG_MARK):].split()
    if not parts:
        return []
    record = {"kind": parts[0]}
    for part in parts[1:]:
        key, sep, value = part.partition("=")
        if sep:
            record[key] = value
    return [record]


def read_small(path):
    with open(path) as handle:
        return handle.read()


def scratch_backing(path):
    """Mount, filesystem and block device backing `path` (best effort)."""
    real = os.path.realpath(path)
    device = os.stat(real).st_dev
    devno = f"{os.major(device)}:{os.minor(device)}"
    best = None
    for line in read_small("/proc/self/mountinfo").splitlines():
        left, _, right = line.partition(" - ")
        fields = left.split()
        tail = right.split()
        if len(fields) < 6 or len(tail) < 2:
            continue
        mount_point = fields[4].replace("\\040", " ")
        prefix = mount_point.rstrip("/") + "/"
        if real == mount_point or real.startswith(prefix):
            if best is None or len(mount_point) >= len(best["mount"]):
                best = {
                    "mount": mount_point,
                    "fstype": tail[0],
                    "source": tail[1],
                    "opts": fields[5],
                }
    info = {"path": real, "dev": devno}
    info.update(best or {})
    sys_dev = f"/sys/dev/block/{devno}"
    info["block_stat"] = f"{sys_dev}/stat" if os.path.exists(f"{sys_dev}/stat") else None
    if os.path.exists(sys_dev):
        info["kname"] = os.path.basename(os.path.realpath(sys_dev))
        for key, names in (
            ("rotational", ("queue/rotational", "../queue/rotational")),
            ("model", ("device/model", "../device/model")),
            ("scheduler", ("queue/scheduler", "../queue/scheduler")),
        ):
            for name in names:
                try:
                    info[key] = read_small(f"{sys_dev}/{name}").strip().replace(" ", "_")
                    break
                except OSError:
                    continue
    return info


def describe_backing(label, info):
    keys = ("path", "mount", "fstype", "source", "dev", "kname", "rotational",
            "model", "scheduler", "opts")
    fields = " ".join(f"{key}={info[key]}" for key in keys if info.get(key) is not None)
    stat_note = "" if info.get("block_stat") else " block_stat=none"
    return f"perf-diag {label}: {fields}{stat_note}"


def diag_counters(pid, block_stat):
    """Cumulative VMM fault/IO counters plus host-wide read counters."""
    counters = {}
    try:
        stat_fields = read_small(f"/proc/{pid}/stat").rsplit(")", 1)[1].split()
        counters["minflt"] = int(stat_fields[7])
        counters["majflt"] = int(stat_fields[9])
    except (OSError, IndexError, ValueError):
        pass
    try:
        for line in read_small(f"/proc/{pid}/io").splitlines():
            if line.startswith("read_bytes:"):
                counters["read_bytes"] = int(line.split()[1])
    except (OSError, IndexError, ValueError):
        pass
    try:
        for line in read_small("/proc/vmstat").splitlines():
            if line.startswith("pgmajfault "):
                counters["sys_pgmajfault"] = int(line.split()[1])
                break
    except (OSError, IndexError, ValueError):
        pass
    if block_stat:
        try:
            fields = read_small(block_stat).split()
            counters["dev_reads"] = int(fields[0])
            counters["dev_read_sectors"] = int(fields[2])
            counters["dev_read_ms"] = int(fields[3])
            counters["dev_inflight"] = int(fields[8])
        except (OSError, IndexError, ValueError):
            pass
    return counters


def last_record(records, kind):
    matching = [record for record in records if record.get("kind") == kind]
    return matching[-1] if matching else None


def us_to_ms(value):
    try:
        return round(int(value) / 1000.0, 1)
    except (TypeError, ValueError):
        return None


def exec_route(record):
    if record is None:
        return "unknown"
    if record.get("transport") != "vsock":
        return f"{record.get('transport', '?')}({record.get('reason', '?')})"
    return f"vsock/conn{record.get('conn', '?')}/{record.get('proto', '?')}"


def resume_diag_row(iteration, sample_ms, timing, before, after, pre_records,
                    post_records):
    row = {"iter": iteration, "total_ms": sample_ms}
    row["resume_rpc_ms"] = round(
        (timing["resume_replied_ns"] - timing["resume_start_ns"]) / 1e6, 1
    )
    attempt = timing["attempt"]
    attempt_rpc = attempt.get("attempt_rpc_ns", [])
    if len(attempt_rpc) > 1:
        row["attempt_rpc_ms"] = ",".join(f"{ns / 1e6:.1f}" for ns in attempt_rpc)
    if "exec_rpc_ns" in attempt:
        row["exec_rpc_ms"] = round(attempt["exec_rpc_ns"] / 1e6, 1)
        row["gap_ms"] = round(
            (attempt["exec_reply_ns"] - attempt["exec_rpc_ns"]
             - timing["resume_replied_ns"]) / 1e6,
            1,
        )
    row["attempts"] = len(attempt_rpc)
    last_err = attempt.get("last_err")
    row["last_err"] = json.dumps(last_err[:120]) if last_err else "-"
    row["vmm_exec_ms"] = attempt.get("vmm_duration_ms")
    pre = last_record(pre_records, "exec")
    post = last_record(post_records, "exec")
    row["pre"] = exec_route(pre)
    row["post"] = exec_route(post)
    both_vsock = (
        pre is not None and post is not None
        and pre.get("transport") == post.get("transport") == "vsock"
    )
    # yes/no only when both commands used vsock; otherwise unknown ("-").
    row["conn_changed"] = (pre.get("conn") != post.get("conn")) if both_vsock else None
    post_execs = [r for r in post_records if r.get("kind") == "exec"]
    row["post_execs"] = len(post_execs)
    if len(post_execs) > 1:
        # Every exec record after resume (failed attempts, serial fallback),
        # so a slow first attempt is not hidden behind a fast retry.
        row["exec_trail"] = ",".join(
            f"{r.get('transport', '?')}:{r.get('outcome', r.get('reason', '?'))}"
            f":{us_to_ms(r.get('req_to_start_us')) or '-'}"
            for r in post_execs
        )
    row["connects"] = sum(1 for r in post_records if r.get("kind") == "connect")
    if post is not None and post.get("transport") == "vsock":
        row["outcome"] = post.get("outcome")
        row["write_ms"] = us_to_ms(post.get("write_us"))
        row["wake"] = post.get("wake")
        row["req_to_start_ms"] = us_to_ms(post.get("req_to_start_us"))
        row["start_to_exit_ms"] = us_to_ms(post.get("start_to_exit_us"))
        row["vsock_total_ms"] = us_to_ms(post.get("total_us"))
    vsock_execs = [r for r in post_execs if r.get("transport") == "vsock"]
    if vsock_execs:
        if any(r.get("wake") not in (None, "ok") for r in vsock_execs):
            row["wake"] = "err"
        # Summed over all vsock exec attempts after resume.
        for key in ("pump_wake", "pump_tx", "pump_timeout", "pump_timeout_reads",
                    "pump_timeout_rx"):
            total = 0
            for record in vsock_execs:
                try:
                    total += int(record.get(key, 0))
                except (TypeError, ValueError):
                    pass
            row[key] = total
    suspend = last_record(timing["suspend_records"], "suspend")
    if suspend is not None:
        row["suspend_mem"] = suspend.get("mem")
        row["suspend_fadvise_ok"] = suspend.get("fadvise_ok")
        row["suspend_write_persist_ms"] = us_to_ms(suspend.get("write_persist_us"))
        row["suspend_resync_ms"] = us_to_ms(suspend.get("resync_us"))
        row["suspend_fadvise_ms"] = us_to_ms(suspend.get("fadvise_us"))
    for key in ("majflt", "minflt", "read_bytes", "sys_pgmajfault", "dev_reads",
                "dev_read_sectors", "dev_read_ms"):
        if key in before and key in after:
            delta = after[key] - before[key]
            if key == "read_bytes":
                row["read_kb"] = delta // 1024
            elif key == "dev_read_sectors":
                row["dev_read_kb"] = delta // 2
            else:
                row[key] = delta
    if "dev_inflight" in after:
        row["dev_inflight"] = after["dev_inflight"]
    return row


def format_diag_row(row):
    def value(item):
        if item is None:
            return "-"
        if isinstance(item, bool):
            return "yes" if item else "no"
        return str(item)

    return "  resume-diag " + " ".join(
        f"{key}={value(item)}" for key, item in row.items()
    )


def print_resume_diag_summary(rows, ceiling):
    diag_print(f"== resume diagnostics ({len(rows)} iterations; VMM_PERF_DIAG=0 disables) ==")
    if not rows:
        diag_print("  resume-diag: no rows recorded")
        return

    def numbers(key, subset=rows):
        return sorted(
            row[key] for row in subset
            if isinstance(row.get(key), (int, float)) and not isinstance(row.get(key), bool)
        )

    def spread(key, subset=rows):
        values = numbers(key, subset)
        if not values:
            return f"{key}=-"
        return (
            f"{key}=median:{fmt_number(statistics.median(values))}"
            f"/p95:{fmt_number(percentile(values, 0.95))}"
            f"/max:{fmt_number(values[-1])}"
        )

    keys = ("total_ms", "resume_rpc_ms", "exec_rpc_ms", "gap_ms", "req_to_start_ms",
            "start_to_exit_ms", "majflt", "read_kb", "sys_pgmajfault", "dev_reads",
            "dev_read_kb", "dev_read_ms", "suspend_write_persist_ms", "suspend_resync_ms",
            "suspend_fadvise_ms")
    for key in keys:
        diag_print(f"  resume-diag-summary {spread(key)}")
    slow = [row for row in rows if isinstance(row.get("total_ms"), int)
            and row["total_ms"] > ceiling]
    fast = [row for row in rows if row not in slow]
    count = len(rows)
    diag_print(
        "  resume-diag-summary "
        f"retried={sum(1 for r in rows if r.get('attempts', 0) > 1)}/{count} "
        f"conn_changed={sum(1 for r in rows if r.get('conn_changed') is True)}/{count} "
        f"conn_unknown={sum(1 for r in rows if r.get('conn_changed') is None)}/{count} "
        f"post_not_vsock={sum(1 for r in rows if not str(r.get('post', '')).startswith('vsock'))}/{count} "
        f"guest_connects={sum(r.get('connects', 0) for r in rows)} "
        f"wake_not_ok={sum(1 for r in rows if r.get('wake') not in (None, 'ok'))}/{count} "
        f"pump_timeout_reads={sum(1 for r in rows if (r.get('pump_timeout_reads') or 0) > 0)}/{count} "
        f"pump_timeout_rx={sum(1 for r in rows if (r.get('pump_timeout_rx') or 0) > 0)}/{count} "
        f"suspend_mapped={sum(1 for r in rows if r.get('suspend_mem') == 'mapped')} "
        f"suspend_uffd={sum(1 for r in rows if r.get('suspend_mem') == 'uffd')} "
        f"fadvise_failed={sum(1 for r in rows if r.get('suspend_fadvise_ok') == 'false')}"
    )
    for label, subset in ((f"over_{ceiling}ms", slow), (f"within_{ceiling}ms", fast)):
        detail = " ".join(
            spread(key, subset)
            for key in ("req_to_start_ms", "start_to_exit_ms", "majflt", "read_kb",
                        "dev_read_ms")
        ) if subset else "-"
        diag_print(f"  resume-diag-summary {label}={len(subset)} {detail}")


samples = {name: [] for name in CEILINGS}
resume_diag_rows = []
completed = 0
owned_artifacts = []  # (path, st_dev, st_ino), transferred via ReleaseScratch
process = None
log_handle = None

try:
    with tempfile.TemporaryDirectory(prefix="tarit-perfgate-", dir="/tmp") as workdir:
        workdir = Path(workdir)
        sock_path = workdir / "vmm.sock"
        log_path = workdir / "vmm.log"
        log_handle = log_path.open("wb")
        environment = os.environ.copy()
        environment["RUST_LOG"] = DIAG_RUST_LOG if DIAG else "error"
        process = subprocess.Popen(
            [str(VMM), "serve", "--socket", str(sock_path)],
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            env=environment,
        )

        ready_deadline = time.monotonic() + 5
        while not sock_path.is_socket() and time.monotonic() < ready_deadline:
            if process.poll() is not None:
                raise InvalidRun("VMM exited before binding its control socket")
            time.sleep(0.01)
        if not sock_path.is_socket():
            raise InvalidRun("VMM control socket was not ready within 5 seconds")

        diag_log = None
        diag_block_stat = None
        if DIAG:
            try:
                diag_log = DiagLog(log_path)
                # The VMM writes suspend images under std::env::temp_dir().
                vmm_tmpdir = environment.get("TMPDIR") or "/tmp"
                backing = scratch_backing(vmm_tmpdir)
                diag_block_stat = backing.get("block_stat")
                diag_print(describe_backing("VMM TMPDIR (suspend images)", backing))
                workdir_backing = scratch_backing(workdir)
                if workdir_backing.get("dev") != backing.get("dev"):
                    diag_print(describe_backing("gate workdir (overlays)", workdir_backing))
            except Exception as error:  # diagnostics must never fail the gate
                diag_print(f"perf-diag: scratch backing unavailable: {error!r}")

        for iteration in range(1, ITERATIONS + 1):
            golden_overlay = workdir / f"golden-{iteration}.cow"
            clone_overlay = workdir / f"clone-{iteration}.cow"
            start = time.monotonic_ns()
            expect(
                sock_path,
                create_request(ROOTFS, golden_overlay),
                "ok",
                "create",
            )
            samples["cold create -> first exec"].append(
                wait_first_exec(sock_path, start)
            )
            samples["VMM RSS"].append(read_rss_kb(process.pid))
            snapshot_marker = f"snapshot-{iteration}"
            exec_success(
                sock_path,
                "mkdir -p /mnt/tarit-perf && "
                "mount -t tmpfs -o size=8m tmpfs /mnt/tarit-perf && "
                f"printf '{snapshot_marker}\\n' > /mnt/tarit-perf/state",
                "prepare in-memory snapshot state",
            )

            start = time.monotonic_ns()
            snapshot_response = expect(
                sock_path,
                {"op": "snapshot", "diff": False},
                "snapshot",
                "full snapshot",
            )
            samples["snapshot (full)"].append(elapsed_ms(start))
            snapshot_path = snapshot_response.get("path")
            if not isinstance(snapshot_path, str) or not snapshot_path:
                raise InvalidRun(f"snapshot response omitted path: {snapshot_response!r}")
            snapshot_identity = scratch_identity(snapshot_path)
            snapshot_device = snapshot_identity["device"]
            snapshot_inode = snapshot_identity["inode"]

            expect(
                sock_path,
                {
                    "op": "release_scratch",
                    "path": snapshot_path,
                    "identity": snapshot_identity,
                },
                "ok",
                "release snapshot ownership",
            )
            snapshot_owned = (snapshot_path, snapshot_device, snapshot_inode)
            owned_artifacts.append(snapshot_owned)

            golden_identity = scratch_identity(golden_overlay)
            golden_device = golden_identity["device"]
            golden_inode = golden_identity["inode"]
            expect(
                sock_path,
                {
                    "op": "release_scratch",
                    "path": str(golden_overlay),
                    "identity": golden_identity,
                },
                "ok",
                "release golden overlay ownership",
            )
            golden_owned = (str(golden_overlay), golden_device, golden_inode)
            owned_artifacts.append(golden_owned)

            diff_marker = f"diff-{iteration}"
            exec_success(
                sock_path,
                f"printf '{diff_marker}\\n' > /mnt/tarit-perf/state",
                "dirty guest memory before diff snapshot",
            )
            start = time.monotonic_ns()
            diff_response = expect(
                sock_path,
                {"op": "snapshot", "diff": True},
                "snapshot",
                "diff snapshot",
            )
            samples["snapshot (diff)"].append(elapsed_ms(start))
            diff_path = diff_response.get("path")
            if not isinstance(diff_path, str) or not diff_path:
                raise InvalidRun(
                    f"diff snapshot response omitted path: {diff_response!r}"
                )
            scratch_identity(diff_path)

            expect(sock_path, {"op": "stop"}, "ok", "stop before restore")
            if os.path.lexists(diff_path):
                raise InvalidRun(
                    f"VMM-owned diff snapshot survived stop: {diff_path}"
                )
            current = os.stat(snapshot_path, follow_symlinks=False)
            if (current.st_dev, current.st_ino) != (
                snapshot_device,
                snapshot_inode,
            ):
                raise InvalidRun("released snapshot identity changed after stop")
            current_overlay = os.stat(golden_overlay, follow_symlinks=False)
            if (current_overlay.st_dev, current_overlay.st_ino) != (
                golden_device,
                golden_inode,
            ):
                raise InvalidRun("released golden overlay identity changed after stop")

            start = time.monotonic_ns()
            # An empty net override is the explicit same-cardinality rebind for this
            # networkless snapshot. Networked restore remains fail-closed until
            # the guest agent supports address/route rebinding.
            expect(
                sock_path,
                {
                    "op": "restore",
                    "snapshot_path": snapshot_path,
                    "overlay": str(clone_overlay),
                    "net": [],
                },
                "restored",
                "restore",
            )
            samples["restore -> first exec"].append(
                wait_first_exec(
                    sock_path,
                    start,
                    f"grep -qx '{snapshot_marker}' /mnt/tarit-perf/state",
                )
            )

            suspend_marker = f"suspend-{iteration}"
            if diag_log is not None:
                try:
                    diag_log.read()  # skip lines from earlier steps
                except Exception:
                    pass
            exec_success(
                sock_path,
                f"printf '{suspend_marker}\\n' > /mnt/tarit-perf/state",
                "prepare in-memory suspend state",
            )
            pre_records = []
            if diag_log is not None:
                try:
                    pre_records = diag_log.read()
                except Exception:
                    pass
            suspend_resume_start = time.monotonic_ns()
            suspend_start = time.monotonic_ns()
            expect(sock_path, {"op": "suspend"}, "ok", "suspend")
            samples["suspend"].append(elapsed_ms(suspend_start))
            # Baseline for the fault/IO deltas, outside the resume stopwatch
            # (it is inside "suspend -> resume -> first exec": a few small
            # /proc and /sys reads).
            diag_before = {}
            if DIAG:
                try:
                    diag_before = diag_counters(process.pid, diag_block_stat)
                except Exception:
                    pass

            resume_start = time.monotonic_ns()
            expect(sock_path, {"op": "resume"}, "ok", "resume")
            resume_replied = time.monotonic_ns()
            attempt_diag = {} if DIAG else None
            samples["resume -> first exec"].append(
                wait_first_exec(
                    sock_path,
                    resume_start,
                    f"grep -qx '{suspend_marker}' /mnt/tarit-perf/state",
                    diag=attempt_diag,
                )
            )
            samples["suspend -> resume -> first exec"].append(
                elapsed_ms(suspend_resume_start)
            )
            if DIAG:
                try:
                    diag_after = diag_counters(process.pid, diag_block_stat)
                    post_records = diag_log.read() if diag_log is not None else []
                    # Records after the marker exec: suspend, then resume/exec.
                    suspend_records = [
                        r for r in post_records if r.get("kind") == "suspend"
                    ]
                    exec_records = [
                        r for r in post_records if r.get("kind") != "suspend"
                    ]
                    row = resume_diag_row(
                        iteration,
                        samples["resume -> first exec"][-1],
                        {
                            "resume_start_ns": resume_start,
                            "resume_replied_ns": resume_replied,
                            "attempt": attempt_diag,
                            "suspend_records": suspend_records,
                        },
                        diag_before,
                        diag_after,
                        pre_records,
                        exec_records,
                    )
                    resume_diag_rows.append(row)
                    diag_print(format_diag_row(row))
                except Exception as error:  # never fail the gate on diagnostics
                    diag_print(f"  resume-diag iter={iteration} unavailable: {error!r}")

            expect(sock_path, {"op": "stop"}, "ok", "final stop")
            if os.path.lexists(clone_overlay):
                raise InvalidRun(
                    f"VMM-owned restore overlay survived stop: {clone_overlay}"
                )
            # The released full snapshot is no longer owned by the VMM. Remove
            # it as soon as this iteration is done so a 100-sample p99 run does
            # not retain tens of GiB of memory images until process exit.
            unlink_owned_snapshot(
                snapshot_path, snapshot_device, snapshot_inode
            )
            owned_artifacts.remove(snapshot_owned)
            unlink_owned_snapshot(
                str(golden_overlay), golden_device, golden_inode
            )
            owned_artifacts.remove(golden_owned)
            completed += 1
            print(f"iteration {iteration}/{ITERATIONS}: complete")

        if DIAG:
            try:
                print_resume_diag_summary(
                    resume_diag_rows, CEILINGS["resume -> first exec"]
                )
            except Exception as error:  # never fail the gate on diagnostics
                diag_print(f"perf-diag: summary unavailable: {error!r}")
        print(
            f"== perf gates (host: {socket.gethostname()}, iterations: {ITERATIONS}) =="
        )
        regression = False
        for name, values in samples.items():
            stats = summarize(values)
            ceiling = CEILINGS[name]
            unit = "KB" if name == "VMM RSS" else "ms"
            passed = stats["p99"] <= ceiling
            regression |= not passed
            result = "PASS" if passed else "FAIL"
            print(
                f"  {result:<4}  {name:<34} "
                f"median={fmt_number(stats['median']):>6} "
                f"p95={stats['p95']:>6} p99={stats['p99']:>6} {unit} "
                f"(p99 <= {ceiling})"
            )
        success_rate = completed * 100.0 / ITERATIONS
        print(
            f"  lifecycle success rate: {completed}/{ITERATIONS} ({success_rate:.1f}%)"
        )
        print(
            "  warm handout: not measured here (warm-pool assignment is an "
            "orchestrator operation, not a VMM API)"
        )
        if regression:
            print("perf: REGRESSION vs p99 ceilings")
            if STRICT:
                raise SystemExit(1)
            print("perf: VMM_PERF_STRICT!=1, not failing threshold regressions")
        else:
            print("perf: all p99 gates within ceilings")
except InvalidRun as error:
    print(f"perf: invalid run: {error}", file=sys.stderr)
    print(
        f"perf: lifecycle success rate before failure: {completed}/{ITERATIONS} "
        f"({completed * 100.0 / ITERATIONS:.1f}%)",
        file=sys.stderr,
    )
    if log_handle is not None:
        log_handle.flush()
    if 'log_path' in locals() and log_path.exists():
        # Opt-in diagnostic lines are reported above; keep the failure tail
        # to the VMM's own warnings and errors, as before.
        tail = [
            line
            for line in log_path.read_text(errors="replace").splitlines()
            if not (DIAG and DIAG_LOG_LINE in line)
        ][-80:]
        if tail:
            print("-- VMM log tail --", file=sys.stderr)
            print("\n".join(tail), file=sys.stderr)
    raise SystemExit(2)
finally:
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
    if log_handle is not None:
        log_handle.close()
    # Remove only exact artifacts whose identity was transferred to this gate.
    for path, device, inode in owned_artifacts:
        try:
            current = os.stat(path, follow_symlinks=False)
            if (
                stat.S_ISREG(current.st_mode)
                and current.st_dev == device
                and current.st_ino == inode
            ):
                os.unlink(path)
        except FileNotFoundError:
            pass
PY
