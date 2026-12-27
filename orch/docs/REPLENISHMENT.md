# Warm-pool replenishment

taritd restores warm VMs from a golden snapshot by default. It cold-boots a
builder for each configured restore class, waits for readiness, runs its
optional prewarm command, captures a snapshot and tears down the builder.
Each restored VM gets a private writable overlay.

A create can lease a ready VM. If the pool is empty, an eligible create can
restore from the class’s golden snapshot on demand. A shape without a usable
golden can still require a cold boot.

After a clone fails to restore, creates boot cold instead of restoring on demand
until a clone restores again, for at most two minutes after the last failure. The
refill keeps trying in the meantime, with a wait that grows to one minute. A full
host does not count as a failure.

## Refill controls

- Set `restore = false` on a class to refill by cold boot. Both modes use
  bounded background concurrency. More simultaneous boots can starve live execs.
- Each class has a hard floor, low watermark, target and high watermark.
  Refill starts below the low watermark and aims for the target. The default
  class targets eight VMs. [Warm-pool settings](CONFIGURATION.md#warm-pool)
- Before its snapshot, a golden VM sets the resolver file from `TARIT_GUEST_DNS`
  and runs `sync`. Its clones then have nothing left to write to their overlays
  after they are restored. If the image has no `sync`, each clone writes it
  itself a few seconds later.
- After a burst of creates, refill waits while more VMs were handed out in the
  last 250 ms than the host has CPUs, for at most one second. Refilling then
  would only slow down the first commands of those VMs. Steady demand is
  refilled as it is served.
- `TARIT_WARM_POOL_PREWARM_CLONES=1` also runs the class’s prewarm command in
  each restored VM before it joins the pool. A clone starts with the command’s
  files in its page cache but still faults their pages in on first use; this
  moves those faults ahead of the create. Each pooled VM then keeps the memory
  the command touched. A clone whose command fails does not join the pool.
- `TARIT_REFILL_CGROUP` and `TARIT_REFILL_CPU_WEIGHT` can place refill VMMs
  in a lower-weight CPU cgroup. The default weight is 10 when configured.

## Historical cold-boot benchmark

On a c8i.metal-48xl, a target of 200 and refill concurrency of 48 delivered
p95 create-to-first-command latencies of 38 ms sequentially, 56 ms for a burst
of 100 and 37 ms with 200 ms between creates. All operations completed.
Raising concurrency to 100 made the staggered run time out at 30 seconds.
These measurements describe cold-boot refill on that host. The
[protected KVM workflow](../../.github/workflows/kvm.yml) defines the current
release thresholds.
