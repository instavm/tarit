//! Real-KVM proof that delayed host storage cannot occupy a vCPU thread and
//! that snapshot quiescence waits for in-flight block completion.

#![cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    feature = "kvm",
    feature = "test-failpoints"
))]

use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::Arc;
use std::time::{Duration, Instant};

use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};
use vmm_core::config::VolumeConfig;
use vmm_core::controller::VmmController;
use vmm_devices::virtio::{blk_transport::BlockTestPoint, QueueConfig, UsedElem};

mod test_support;
use test_support::{agent_vm_config, guest_stdout};

fn wait_for_delayed_service(controller: &VmmController, volume_index: usize) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while controller
        .test_block_delayed_services(volume_index)
        .expect("read delayed block request count")
        == 0
    {
        assert!(
            Instant::now() < deadline,
            "delayed block request never started"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn delayed_volume_io_isolated_from_vcpu_and_quiesced_for_snapshot() {
    let mut data = tempfile::NamedTempFile::new().expect("create data volume");
    data.as_file_mut()
        .set_len(4 * 1024 * 1024)
        .expect("size data volume");
    data.as_file_mut()
        .seek(SeekFrom::Start(0))
        .expect("seek data volume");
    data.as_file_mut()
        .write_all(&vec![0xa5; 1024])
        .expect("seed data volume");
    data.as_file_mut().sync_all().expect("sync data volume");

    let mut config = agent_vm_config(512);
    config.volumes.push(VolumeConfig {
        path: data.path().to_string_lossy().into_owned(),
        read_only: false,
        overlay: None,
        inherited_fd: None,
    });

    let controller = Arc::new(VmmController::new());
    controller.create_live(config).expect("boot VM");
    assert_eq!(
        guest_stdout(
            &controller,
            "dd if=/dev/vdb of=/dev/null bs=512 count=1 2>/dev/null; printf ready"
        ),
        "ready"
    );

    controller
        .set_test_block_service_delay(1, Duration::from_millis(750))
        .expect("enable volume delay");
    let writer_controller = Arc::clone(&controller);
    let writer = std::thread::spawn(move || {
        writer_controller.exec(
            "dd if=/dev/zero of=/dev/vdb bs=512 count=1 conv=fsync 2>/dev/null; printf write-one",
            15_000,
        )
    });
    wait_for_delayed_service(&controller, 1);

    let pause_started = Instant::now();
    controller
        .test_vcpu_pause_round_trip()
        .expect("vCPU pause round trip during delayed storage");
    let pause_elapsed = pause_started.elapsed();
    assert!(
        pause_elapsed < Duration::from_millis(250),
        "vCPU control path waited on the delayed storage backend: {:?}",
        pause_elapsed
    );
    eprintln!("vCPU pause/resume during delayed storage: {pause_elapsed:?}");
    let (code, stdout, stderr, _) = writer.join().expect("join writer").expect("writer exec");
    assert_eq!(code, 0, "writer failed: {stderr}");
    assert_eq!(stdout, "write-one");

    let snapshot_writer_controller = Arc::clone(&controller);
    let snapshot_writer = std::thread::spawn(move || {
        snapshot_writer_controller.exec(
            "dd if=/dev/zero of=/dev/vdb bs=512 count=1 seek=1 conv=fsync 2>/dev/null; printf write-two",
            15_000,
        )
    });
    wait_for_delayed_service(&controller, 1);
    let snapshot_started = Instant::now();
    let snapshot = controller
        .snapshot(false)
        .expect("snapshot with in-flight delayed block request");
    let snapshot_elapsed = snapshot_started.elapsed();
    assert!(
        snapshot_elapsed >= Duration::from_millis(500),
        "snapshot did not wait for in-flight storage: {:?}",
        snapshot_elapsed
    );
    eprintln!("snapshot quiescence during delayed storage: {snapshot_elapsed:?}");
    let (code, stdout, stderr, _) = snapshot_writer
        .join()
        .expect("join snapshot writer")
        .expect("snapshot writer exec");
    assert_eq!(code, 0, "snapshot writer failed: {stderr}");
    assert_eq!(stdout, "write-two");
    controller
        .set_test_block_service_delay(1, Duration::ZERO)
        .expect("disable volume delay");
    controller.stop().expect("stop VM");

    let mut persisted = [0xff_u8; 1024];
    data.as_file_mut()
        .seek(SeekFrom::Start(0))
        .expect("seek persisted data");
    data.as_file_mut()
        .read_exact(&mut persisted)
        .expect("read persisted data");
    assert_eq!(persisted, [0_u8; 1024]);
    assert!(
        !std::path::Path::new(&snapshot).exists(),
        "owned snapshot was not cleaned up on stop"
    );
}

#[test]
fn storage_quiescence_timeout_fails_snapshot_and_resumes_source() {
    let mut data = tempfile::NamedTempFile::new().expect("create data volume");
    data.as_file_mut()
        .set_len(4 * 1024 * 1024)
        .expect("size data volume");

    let mut config = agent_vm_config(512);
    config.volumes.push(VolumeConfig {
        path: data.path().to_string_lossy().into_owned(),
        read_only: false,
        overlay: None,
        inherited_fd: None,
    });

    let controller = Arc::new(VmmController::new());
    controller.create_live(config).expect("boot VM");
    assert_eq!(
        guest_stdout(&controller, "printf source-ready"),
        "source-ready"
    );

    controller
        .set_test_block_service_delay(1, Duration::from_millis(6_500))
        .expect("enable blocking volume delay");
    let writer_controller = Arc::clone(&controller);
    let writer = std::thread::spawn(move || {
        writer_controller.exec(
            "dd if=/dev/zero of=/dev/vdb bs=512 count=1 conv=fsync 2>/dev/null; printf delayed-write",
            20_000,
        )
    });
    wait_for_delayed_service(&controller, 1);

    let snapshot_started = Instant::now();
    let error = controller
        .snapshot(false)
        .expect_err("snapshot unexpectedly ignored block-worker timeout");
    let snapshot_elapsed = snapshot_started.elapsed();
    assert!(
        error
            .to_string()
            .contains("block I/O worker quiescence timed out"),
        "unexpected snapshot failure: {error}"
    );
    assert!(
        error.is_retryable(),
        "a healthy busy block worker must be reported as retryable: {error}"
    );
    assert!(
        (Duration::from_millis(4_800)..Duration::from_secs(6)).contains(&snapshot_elapsed),
        "block-worker timeout was not bounded at five seconds: {snapshot_elapsed:?}"
    );

    assert_eq!(
        guest_stdout(&controller, "echo source-resumed"),
        "source-resumed\n",
        "snapshot failure left the source vCPU paused"
    );
    let (code, stdout, stderr, _) = writer
        .join()
        .expect("join delayed writer")
        .expect("delayed writer exec");
    assert_eq!(code, 0, "delayed writer failed: {stderr}");
    assert_eq!(stdout, "delayed-write");
    controller.stop().expect("stop VM after quiescence timeout");
}

const HEADS: u16 = 5;

struct Ring(Arc<GuestMemoryMmap>, QueueConfig);

impl Ring {
    fn read<T: vm_memory::ByteValued>(&self, addr: u64) -> T {
        self.0.read_obj(GuestAddress(addr)).unwrap()
    }

    fn avail(&self) -> u16 {
        self.read(self.1.avail_ring_addr + 2)
    }

    fn used(&self) -> u16 {
        self.read(self.1.used_ring_addr + 2)
    }

    fn slot(&self, index: u16) -> u64 {
        u64::from(index % self.1.size)
    }

    fn heads(&self, start: u16) -> Vec<u16> {
        (0..HEADS)
            .map(|i| self.read(self.1.avail_ring_addr + 4 + 2 * self.slot(start.wrapping_add(i))))
            .collect()
    }

    fn assert_completions(&self, start: u16, heads: &[u16]) {
        assert_eq!(
            self.avail(),
            start.wrapping_add(HEADS),
            "unexpected submission"
        );
        assert_eq!(self.used(), self.avail(), "missing or extra completion");
        for (i, head) in heads.iter().enumerate() {
            let slot = self.slot(start.wrapping_add(i as u16));
            let used: UsedElem = self.read(self.1.used_ring_addr + 4 + 8 * slot);
            assert_eq!(used.id, u32::from(*head));
            assert_eq!(used.len, 4097, "4 KiB read plus its status byte");
        }
    }
}

fn wait_until(label: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {label}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

// The first arrival at a boundary waits for an explicit release. Bound both
// sides so a broken device cannot hang the test or its teardown.
#[derive(Default)]
struct Latch {
    entered: AtomicBool,
    released: AtomicBool,
}

impl Latch {
    fn enter(&self) {
        if !self.entered.swap(true, SeqCst) {
            wait_until("latch release", || self.released.load(SeqCst));
        }
    }

    fn wait(&self) {
        wait_until("latch arrival", || self.entered.load(SeqCst));
    }

    fn release(&self) {
        self.released.store(true, SeqCst);
    }
}

fn five_reads(fresh_restore: bool) {
    use std::os::unix::fs::FileExt;
    use vmm_sys_util::eventfd::EventFd;

    let disk = tempfile::NamedTempFile::new().unwrap();
    disk.as_file().set_len(4 << 20).unwrap();
    for i in 1..=HEADS {
        disk.as_file()
            .write_all_at(&vec![b'0' + i as u8; 4096], u64::from(i) * 65536)
            .unwrap();
    }
    let mut config = agent_vm_config(256);
    config.volumes.push(VolumeConfig {
        path: disk.path().to_str().unwrap().into(),
        read_only: false,
        overlay: None,
        inherited_fd: None,
    });
    let source = Arc::new(VmmController::new());
    source.create_live(config).unwrap();
    guest_stdout(
        &source,
        "mkdir -p /run/blk-test && mount -t tmpfs tmpfs /run/blk-test && \
        printf durable | dd of=/dev/vdb bs=1 conv=notrunc,fsync 2>/dev/null",
    );

    if !fresh_restore {
        // Exceed the worker's 2 ms pass budget on the first read, leaving
        // the other four heads on the avail ring when the worker parks.
        source
            .set_test_block_service_delay(1, Duration::from_millis(10))
            .unwrap();
    }
    let dev = source.test_block_device(1);
    let (mem, cfg) = dev.test_ring();
    let ring = Ring(mem, cfg);
    let start = ring.used();
    assert_eq!(start, ring.avail());
    let backing = Arc::new(Latch::default());
    let irq = Arc::new(Latch::default());
    let parked = Arc::new(Latch::default());
    let (b, i, p) = (backing.clone(), irq.clone(), parked.clone());
    dev.set_test_hook(Arc::new(move |point| match point {
        BlockTestPoint::BeforeBacking => b.enter(),
        BlockTestPoint::BeforeIrq => i.enter(),
        BlockTestPoint::BeforeWorkerPause if fresh_restore => p.enter(),
        BlockTestPoint::WorkerPauseRequested if !fresh_restore => p.enter(),
        _ => {}
    }));

    // Keep all results in guest RAM. Nonadjacent direct reads prevent cache
    // hits, readahead and merging. Submit once, even if agent transport fails.
    let (code, _, stderr, _) = source
        .exec(
            "cd /run/blk-test && : >done && for i in 1 2 3 4 5; do \
         (dd if=/dev/vdb of=data.$i bs=4096 skip=$((16*i)) count=1 iflag=direct && \
          echo $i >> done) </dev/null >/dev/null 2>&1 & done",
            10_000,
        )
        .unwrap();
    assert_eq!(code, 0, "{stderr}");
    backing.wait();
    wait_until("five outstanding heads", || {
        ring.avail().wrapping_sub(start) == HEADS
    });
    assert_eq!(ring.used(), start);
    let heads = ring.heads(start);
    assert_eq!(
        heads.iter().collect::<std::collections::HashSet<_>>().len(),
        usize::from(HEADS)
    );

    let stopping = source.clone();
    let park = std::thread::spawn(move || {
        if fresh_restore {
            stopping.pause()
        } else {
            stopping.suspend()
        }
    });
    parked.wait();
    // The vCPUs and their LAPICs are now captured. Let the ordinary backing
    // read finish and observe the first published completion before irqfd.
    backing.release();
    irq.wait();
    assert_ne!(ring.used(), start);
    let withheld = EventFd::new(libc::EFD_NONBLOCK).unwrap();
    if fresh_restore {
        // Collect the source edges locally so only a fresh restore's pending
        // IRQ replay can wake the guest. Keep the source parked through capture.
        dev.set_irq_evt(withheld.try_clone().unwrap());
    } else {
        assert_eq!(
            ring.used(),
            start.wrapping_add(1),
            "four reads must await resume"
        );
    }
    irq.release();
    if fresh_restore {
        wait_until("all five published completions", || {
            ring.used() == start.wrapping_add(HEADS)
        });
        ring.assert_completions(start, &heads);
    }
    parked.release();
    park.join().unwrap().unwrap();

    let target = if fresh_restore {
        assert!(withheld.read().unwrap() > 0);
        let snapshot = source.snapshot(false).unwrap();
        let target = Arc::new(VmmController::new());
        target
            .restore(
                &snapshot,
                Some(
                    test_support::private_overlay_path("blk-irq")
                        .to_str()
                        .unwrap()
                        .into(),
                ),
            )
            .unwrap();
        target
    } else {
        source.resume().unwrap();
        source.clone()
    };
    // No further data-volume I/O. dd appends its tag only on a successful
    // read; compare the whole buffer for each request inside the restored VM.
    let result = guest_stdout(&target, "cd /run/blk-test && \
        for t in $(seq 1 100); do [ \"$(wc -l <done 2>/dev/null)\" = 5 ] && break; sleep 0.05; done; \
        for i in 1 2 3 4 5; do head -c 4096 /dev/zero | tr '\\000' \"$i\" | cmp - data.$i || exit 1; done; sort done");
    assert_eq!(
        result.lines().collect::<Vec<_>>(),
        ["1", "2", "3", "4", "5"]
    );
    let (mem, cfg) = target.test_block_device(1).test_ring();
    Ring(mem, cfg).assert_completions(start, &heads);
    target.stop().unwrap();
    if fresh_restore {
        source.stop().unwrap();
    }
    let mut witness = [0; 7];
    disk.reopen().unwrap().read_exact(&mut witness).unwrap();
    assert_eq!(&witness, b"durable");
}

#[test]
fn five_outstanding_reads_survive_in_place_suspend() {
    five_reads(false);
}

#[test]
fn fresh_restore_reaps_five_parked_completions() {
    five_reads(true);
}
