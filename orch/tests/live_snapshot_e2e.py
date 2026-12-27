#!/usr/bin/env python3
"""Driver of e2e_live_snapshot.sh: snapshots of VMs that never stop writing.

A program in the guest writes to its disk all the time, makes the disk grow, and
remembers in memory what the disk must hold. It goes on in every restored VM and
reads the disk back there, so a disk that is older or newer than the memory it
was captured with, or torn, shows as a difference.
"""

import base64
import concurrent.futures
import os
import signal
import time

from jail_pool_e2e import RUN, Taritd, errors_in_log, ok, run, subprocess

SOURCES = int(os.environ.get("LIVE_SNAPSHOT_SOURCES", "2"))
ROUNDS = int(os.environ.get("LIVE_SNAPSHOT_ROUNDS", "10"))

# Each step overwrites one block of a ring and adds one to a log, both synced.
# Before it, the ring is read from the disk and must hold the last steps.
WRITER = r"""
use strict; use warnings; use IO::Handle;
my ($disk, $memory) = @ARGV;
my ($size, $slots) = (4096, 128);
sub block { pack("Q<", $_[0]) x ($size / 8) }
sub put {
    my ($file, $at, $data) = @_;
    sysseek($file, $at, 0) && syswrite($file, $data) == length($data) && $file->sync or die "write: $!";
}
sub cold {    # read from the disk, not from the page cache
    my ($file, $at, $length) = @_;
    my $data = "";
    syscall(221, fileno($file), 0, 0, 4) == 0 or die "fadvise: $!";
    sysseek($file, $at, 0) or die "seek: $!";
    while (length($data) < $length) {
        sysread($file, $data, $length - length($data), length($data)) or die "short read: $!";
    }
    return $data;
}
sub say_in { open(my $f, ">", "$memory/new") or die; print $f $_[1]; close($f); rename("$memory/new", "$memory/$_[0]") or die }
sub same {
    my ($what, $first, $found, $want) = @_;
    return if $found eq $want;
    for my $i (0 .. length($want) / $size - 1) {
        my ($f, $w) = map { substr($_, $i * $size, $size) } $found, $want;
        next if $f eq $w;
        say_in("bad", sprintf("%s: block %d holds step %d, memory says %d", $what, $first + $i, unpack("Q<", $f), unpack("Q<", $w)));
        exit 1;
    }
}
$SIG{__DIE__} = sub { say_in("bad", "writer: $_[0]") };
open(my $ring, "+>", "$disk/ring") or die; open(my $log, "+>", "$disk/log") or die;
my ($want, $step) = ("\0" x ($size * $slots), 0);
put($ring, 0, $want);
until (-e "$memory/stop") {
    same("ring", 0, cold($ring, 0, length $want), $want);
    $step++;
    my $at = $step % $slots * $size;
    put($ring, $at, block($step));
    substr($want, $at, $size) = block($step);
    put($log, ($step - 1) * $size, block($step));
    say_in("step", $step);
    select(undef, undef, undef, 0.001);
}
same("ring", 0, cold($ring, 0, length $want), $want);
-s $log == $step * $size or die sprintf("the log has %d bytes after step %d", -s $log, $step);
for (my $i = 0; $i < $step; $i += 256) {
    my $last = $i + 256 < $step ? $i + 256 : $step;
    same("log", $i, cold($log, $i * $size, ($last - $i) * $size), join("", map { block($_) } $i + 1 .. $last));
}
say_in("done", $step);
"""


def step(vm):
    return int(run(vm, "cat /tmp/live/step"))


def wait(vm, condition, what):
    """Until `condition`, a shell test, holds. A difference fails at once."""
    answer = run(
        vm,
        f"i=0; while ! {{ {condition}; }} && [ ! -e /tmp/live/bad ] && [ $i -lt 3000 ]; "
        "do sleep 0.01; i=$((i+1)); done; "
        f"cat /tmp/live/bad 2>/dev/null || {{ {condition}; }} || echo 'not within 30 s'",
    )
    assert not answer, f"{what}: {answer}"


def start_writer(vm):
    script = base64.b64encode(WRITER.encode()).decode()
    run(
        vm,
        f"mkdir -p /root/live /tmp/live && echo {script} | base64 -d > /root/live.pl && "
        "(setsid perl /root/live.pl /root/live /tmp/live </dev/null >/tmp/live/out 2>&1 &)",
    )
    wait(vm, "[ -e /tmp/live/step ]", "the writer starts")


def check(vm, least, what):
    """The writer goes on in `vm`, and all it ever wrote is on the disk."""
    first = step(vm)
    assert first >= least, f"{what}: at step {first}, but asked for after step {least}"
    wait(vm, f"[ $(cat /tmp/live/step) -ge {first + 20} ]", f"{what}: twenty more steps")
    sectors = "awk '{print $3}' /sys/block/vda/stat"
    before = int(run(vm, f"sync; echo 3 > /proc/sys/vm/drop_caches; {sectors}; touch /tmp/live/stop").split()[0])
    wait(vm, "[ -e /tmp/live/done ]", f"{what}: the whole log")
    written = int(run(vm, "cat /tmp/live/done")) * 4096
    read = 512 * (int(run(vm, sectors)) - before)
    assert read >= written, f"{what}: checked {written} bytes but read only {read} from the disk"
    errors = run(vm, "dmesg | grep -iE 'ext4-fs error|i/o error|corrupt' || true")
    assert not errors, f"{what}: {errors}"


def follow(number):
    labels = {"source": str(number)}
    created = ok("POST", "/v1/vms", {"vcpus": 1, "memory_mib": 256, "labels": labels})
    assert created.get("labels") == labels, f"source {number}: the create answered {created}"
    vm = created["id"]
    start_writer(vm)
    times = []
    for turn in range(1, ROUNDS + 1):
        what = f"source {number}, round {turn}"
        before = step(vm)
        started = time.monotonic()
        snapshot = ok("POST", f"/v1/vms/{vm}/snapshot", {})["snapshot_id"]
        during = step(vm)
        assert during > before, f"{what}: the source wrote nothing meanwhile"
        copies = [("restore", ok("POST", "/v1/restore", {"snapshot_id": snapshot})["id"])]
        times.append(time.monotonic() - started)
        if turn % 5 == 0:
            copies.append(("fork", ok("POST", f"/v1/vms/{vm}/fork", {})["vm"]["id"]))
        for how, copy in copies:
            check(copy, before, f"{what}, {how}")
            ok("DELETE", f"/v1/vms/{copy}")
        ok("DELETE", f"/v1/snapshots/{snapshot}")
    wait(vm, "true", f"source {number} itself")

    # The test must be able to fail: a block from the future is noticed.
    run(
        vm,
        "perl -e 'print pack(\"Q<\", 1 << 40) x 512' | dd of=/root/live/ring bs=4096 conv=notrunc "
        "seek=$(( ($(cat /tmp/live/step) + 64) % 128 )) 2>/dev/null; "
        "i=0; while [ ! -e /tmp/live/bad ] && [ $i -lt 1000 ]; do sleep 0.01; i=$((i+1)); done",
    )
    noticed = run(vm, "cat /tmp/live/bad")
    assert f"holds step {1 << 40}" in noticed, f"a wrong block was not noticed: {noticed}"
    size = int(run(vm, "stat -c %s /root/live/log"))
    ok("DELETE", f"/v1/vms/{vm}")
    times.sort()
    print(
        f"  source {number}: {ROUNDS} restores and {ROUNDS // 5} forks are right, log {size >> 20} MiB, "
        f"snapshot and restore median {1e3 * times[len(times) // 2]:.0f} ms, slowest {1e3 * times[-1]:.0f} ms",
        flush=True,
    )


def main():
    for name in ("sockets", "runtime"):
        (RUN / name).mkdir(mode=0o700)
    subprocess.run(
        ["cp", "--reflink=auto", "--sparse=always", os.environ["TARIT_ROOTFS"], RUN / "rootfs.ext4"],
        check=True,
    )
    (RUN / "config.toml").write_text("[warm_pool]\nenabled = false\n")
    taritd = Taritd()
    try:
        taritd.start()
        with concurrent.futures.ThreadPoolExecutor(SOURCES) as pool:
            started = [pool.submit(follow, number) for number in range(1, SOURCES + 1)]
            failed = [str(one.exception()) for one in started if one.exception()]
        assert not failed, "\n".join(failed)
        errors = errors_in_log()
        assert not errors, "\n".join(errors[:10])
        print(f"PASS: {SOURCES * ROUNDS} restores and {SOURCES * (ROUNDS // 5)} forks", flush=True)
    finally:
        taritd.stop(signal.SIGTERM)


if __name__ == "__main__":
    main()
