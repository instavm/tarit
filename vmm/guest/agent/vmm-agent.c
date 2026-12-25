#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <arpa/inet.h>
#include <signal.h>
#include <poll.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#ifdef __linux__
#include <net/if.h>
#include <net/route.h>
#include <linux/falloc.h>
#include <linux/random.h>
#include <linux/vm_sockets.h>
#include <ftw.h>
#include <grp.h>
#include <limits.h>
#include <pty.h>
#include <sys/mount.h>
#include <sys/random.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/vfs.h>
#include "worker-supervisor.h"
#endif

#define EXEC_PREFIX "VMM_EXEC:"
#define EXEC_PREFIX_LEN 9
#define PROBE_PREFIX "VMM_PROBE:"
#define PROBE_PREFIX_LEN 10
#define REPAIR_NET_PREFIX "VMM_REPAIR_NET:"
#define REPAIR_NET_PREFIX_LEN 15

/* Host-side vsock port the agent dials for the exec channel. The VMM bridges
 * (guest_cid, this port) → a per-VM host Unix socket the controller accepts on.
 * vsock gives exec its own framed, per-connection stream that never interleaves
 * with kernel console output on ttyS0, so exec can't desync under IRQ load and
 * a dead connection after restore is cleanly re-dialed. Serial stays as a
 * fallback for kernels/hosts without a virtio-vsock device. */
#define VMM_EXEC_VSOCK_PORT 1024
#define VMM_PTY_VSOCK_PORT 1022
#define VMM_SESSION_VSOCK_PORT 1021
#define LINE_MAX_LEN 4096
#define VSOCK_RECONNECT_BACKOFF_INITIAL_US 10000U
#define VSOCK_RECONNECT_BACKOFF_MAX_US 1000000U

#define PTY_FRAME_DATA 0
#define PTY_FRAME_RESIZE 1
#define PTY_FRAME_EXIT 2
#define PTY_FRAME_ERROR 3
#define PTY_FRAME_START 4
#define PTY_MAX_FRAME_LEN (16U * 1024U * 1024U)
/* Agent sessions (tarit-proto `agent` module). One host-initiated stream per
 * operation, framed like PTY streams: [type][u32 BE length][payload]. */
#define SESSION_MAX_FRAME_LEN (1024U * 1024U)
#define SESSION_CHUNK_BYTES (64U * 1024U)
#define SESSION_MAX_LIST_FIELDS 4096U
#define SESSION_EXIT_DRAIN_MS 250
#define SESSION_EXIT_DRAIN_MAX_MS 2000U
#define SESSION_FRAME_OPEN 1
#define SESSION_FRAME_DATA 2
#define SESSION_FRAME_END 3
#define SESSION_FRAME_SIGNAL 4
#define SESSION_FRAME_STARTED 16
#define SESSION_FRAME_OUT 17
#define SESSION_FRAME_ERR 18
#define SESSION_FRAME_EXIT 19
#define SESSION_FRAME_OK 20
#define SESSION_FRAME_ERROR 21
#define SESSION_FRAME_RECORD 22
#define SESSION_OP_EXEC 1
#define SESSION_OP_WRITE_FILE 2
#define SESSION_OP_READ_FILE 3
#define SESSION_OP_LIST_DIR 4
#define SESSION_OP_STAT 5
#define SESSION_OP_MKDIR 6
#define SESSION_OP_REMOVE 7
#define SESSION_OP_RENAME 8
#define SESSION_OP_EXEC_START 9
#define SESSION_OP_EXEC_INFO 10
#define SESSION_OP_EXEC_READ 11
#define SESSION_OP_EXEC_SIGNAL 12
#define SESSION_OP_EXEC_REMOVE 13
#define SESSION_FIELD_COMMAND 1
#define SESSION_FIELD_ARG 2
#define SESSION_FIELD_ENV 3
#define SESSION_FIELD_CWD 4
#define SESSION_FIELD_FLAGS 5
#define SESSION_FIELD_PATH 6
#define SESSION_FIELD_PATH2 7
#define SESSION_FIELD_MODE 8
#define SESSION_FIELD_OFFSET 9
#define SESSION_FIELD_LENGTH 10
#define SESSION_FIELD_UID 11
#define SESSION_FIELD_GID 12
#define SESSION_FIELD_EXEC_ID 13
#define SESSION_FIELD_WAIT_MS 14
#define SESSION_FIELD_SIGNAL 15
#define SESSION_FIELD_ERR_OFFSET 16
#define SESSION_RECORD_ID 1
#define SESSION_RECORD_PID 2
#define SESSION_RECORD_STATE 3
#define SESSION_RECORD_EXIT_CODE 4
#define SESSION_RECORD_STARTED_MS 5
#define SESSION_RECORD_ENDED_MS 6
#define SESSION_RECORD_STDOUT_START 7
#define SESSION_RECORD_STDOUT_END 8
#define SESSION_RECORD_STDERR_START 9
#define SESSION_RECORD_STDERR_END 10
#define SESSION_RECORD_COMMAND 11
#define SESSION_RECORD_ARG 12
#define SESSION_FLAG_STDIN (1U << 0)
#define SESSION_FLAG_DETACH (1U << 1)
#define SESSION_FLAG_PARENTS (1U << 2)
#define SESSION_FLAG_RECURSIVE (1U << 3)
#define EXEC_FRAME_MAGIC "VEX2"
#define EXEC_FRAME_MAGIC_LEN 4U
#define EXEC_FRAME_VERSION 2U
#define EXEC_FRAME_REQUEST 1U
#define EXEC_FRAME_START 2U
#define EXEC_FRAME_STDOUT 3U
#define EXEC_FRAME_STDERR 4U
#define EXEC_FRAME_EXIT 5U
#define EXEC_FRAME_ERROR 6U
#define EXEC_FRAME_MAX_PAYLOAD (1024U * 1024U)
#define EXEC_STREAM_CHUNK_BYTES (16U * 1024U)
#define EXEC_PROTOCOL_LINE "VMM_VSOCK_EXEC_PROTO=2\n"
#define CLONE_REPAIR_PREFIX_V2 "__TARIT_CLONE_REPAIR_V2__"
#define CLONE_REPAIR_PREFIX_V2_LEN (sizeof(CLONE_REPAIR_PREFIX_V2) - 1U)
#define CLONE_REPAIR_PREFIX_V3 "__TARIT_CLONE_REPAIR_V3__"
#define CLONE_REPAIR_PREFIX_V3_LEN (sizeof(CLONE_REPAIR_PREFIX_V3) - 1U)
#define CLONE_REPAIR_SEED_BYTES 32U
#define CLONE_REPAIR_ID_BYTES 16U
#define CLONE_REPAIR_NONCE_BYTES (CLONE_REPAIR_SEED_BYTES + CLONE_REPAIR_ID_BYTES)
#define CLONE_REPAIR_OK_V2 "TARIT_CLONE_REPAIR_V2_OK"
#define CLONE_REPAIR_OK_V3 "TARIT_CLONE_REPAIR_V3_OK"
#define CLONE_REPAIR_HOOK_SUFFIX ":hook"
#define CLONE_REPAIR_OK_HOOK "TARIT_CLONE_REPAIR_V3_HOOK_OK"
#define POST_FORK_HOOK_PATH "/usr/libexec/tarit/post-fork"
#define CLONE_REPAIR_STAGE_PATH "/run/tarit/clone-repair-stage"

/* A sane default PATH so commands (node, python, ...) resolve when we run as
 * init on an OCI-derived rootfs where no login shell exported one. */
#define DEFAULT_PATH "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

static const char *json_value_for_key(const char *json, const char *key);
static bool json_get_u16(const char *json, const char *key, uint16_t *out);
#ifdef __linux__
static int read_line_with_prefix(int fd, const unsigned char *prefix, size_t prefix_len,
                                 char *line, size_t cap, bool ignore_overflow);
static int read_exact_fd(int fd, void *buf, size_t len);
#endif

static int write_all(int fd, const void *buf, size_t len) {
    const unsigned char *p = (const unsigned char *)buf;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

#ifdef __linux__
static int hex_nibble(unsigned char value) {
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    if (value >= 'A' && value <= 'F') return value - 'A' + 10;
    return -1;
}

static int decode_hex_bytes(const char *encoded, unsigned char *output, size_t output_len) {
    for (size_t i = 0; i < output_len; i++) {
        int high = hex_nibble((unsigned char)encoded[i * 2U]);
        int low = hex_nibble((unsigned char)encoded[i * 2U + 1U]);
        if (high < 0 || low < 0) {
            errno = EINVAL;
            return -1;
        }
        output[i] = (unsigned char)((high << 4) | low);
    }
    return 0;
}

static int decode_clone_repair_request(const char *command,
                                       unsigned char nonce[CLONE_REPAIR_NONCE_BYTES],
                                       struct timespec *host_realtime, int *protocol_version, bool *require_hook) {
    size_t prefix_len;
    size_t timestamp_bytes;
    if (strncmp(command, CLONE_REPAIR_PREFIX_V3, CLONE_REPAIR_PREFIX_V3_LEN) == 0) {
        prefix_len = CLONE_REPAIR_PREFIX_V3_LEN;
        timestamp_bytes = 12U;
        *protocol_version = 3;
    } else if (strncmp(command, CLONE_REPAIR_PREFIX_V2, CLONE_REPAIR_PREFIX_V2_LEN) == 0) {
        prefix_len = CLONE_REPAIR_PREFIX_V2_LEN;
        timestamp_bytes = 0U;
        *protocol_version = 2;
    } else {
        errno = EINVAL;
        return -1;
    }
    size_t expected_len = prefix_len + (CLONE_REPAIR_NONCE_BYTES + timestamp_bytes) * 2U;
    size_t len = strlen(command);
    *require_hook = *protocol_version == 3 && len == expected_len + sizeof(CLONE_REPAIR_HOOK_SUFFIX) - 1 &&
                    strcmp(command + expected_len, CLONE_REPAIR_HOOK_SUFFIX) == 0;
    if ((len != expected_len && !*require_hook) ||
        decode_hex_bytes(command + prefix_len, nonce, CLONE_REPAIR_NONCE_BYTES) < 0) {
        errno = EINVAL;
        return -1;
    }
    if (*protocol_version == 3) {
        unsigned char encoded_time[12];
        if (decode_hex_bytes(command + prefix_len + CLONE_REPAIR_NONCE_BYTES * 2U,
                             encoded_time, sizeof(encoded_time)) < 0) {
            return -1;
        }
        uint64_t seconds = 0;
        uint32_t nanoseconds = 0;
        for (size_t i = 0; i < 8U; i++) seconds = (seconds << 8U) | encoded_time[i];
        for (size_t i = 8U; i < 12U; i++) nanoseconds = (nanoseconds << 8U) | encoded_time[i];
        time_t converted_seconds = (time_t)seconds;
        if (nanoseconds >= 1000000000U || converted_seconds < 0 ||
            (uint64_t)converted_seconds != seconds) {
            errno = ERANGE;
            return -1;
        }
        host_realtime->tv_sec = converted_seconds;
        host_realtime->tv_nsec = (long)nanoseconds;
    }
    return 0;
}

struct repair_progress {
    int fd;
    uint64_t request_id;
};

static int send_exec_chunk(int fd, uint8_t kind, uint64_t request_id, const void *bytes, uint32_t len);

static void set_clone_repair_stage(const struct repair_progress *progress, const char *stage) {
    /* The VMM retains complete stderr frames even when this request times out
     * and its socket is closed. Report only the fixed stage name. */
    if (progress != NULL) {
        char line[64];
        int n = snprintf(line, sizeof(line), "stage=%s\n", stage);
        if (n > 0 && (size_t)n < sizeof(line)) {
            (void)send_exec_chunk(progress->fd, EXEC_FRAME_STDERR, progress->request_id, line, (uint32_t)n);
        }
    }
    int fd = open(CLONE_REPAIR_STAGE_PATH,
                  O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return;
    (void)write_all(fd, stage, strlen(stage));
    (void)write_all(fd, "\n", 1);
    (void)close(fd);
}

static int run_post_fork_hook(const char *clone_id, bool required) {
    struct stat st;
    int hook_fd = open(POST_FORK_HOOK_PATH, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (hook_fd < 0) {
        return errno == ENOENT && !required ? 0 : -1;
    }
    if (fstat(hook_fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_uid != 0 ||
        (st.st_mode & 0022) != 0 || (st.st_mode & 0111) == 0) {
        close(hook_fd);
        errno = EPERM;
        return -1;
    }
    if (fcntl(hook_fd, F_SETFD, 0) < 0) {
        close(hook_fd);
        return -1;
    }

    char fd_path[64];
    char clone_env[64];
    int fd_path_len = snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", hook_fd);
    int clone_env_len = snprintf(clone_env, sizeof(clone_env), "TARIT_CLONE_ID=%s", clone_id);
    if (fd_path_len <= 0 || (size_t)fd_path_len >= sizeof(fd_path) || clone_env_len != 47) {
        close(hook_fd);
        errno = EOVERFLOW;
        return -1;
    }
    char *const argv[] = { (char *)POST_FORK_HOOK_PATH, NULL };
    char *const envp[] = {
        clone_env,
        (char *)"TARIT_POST_FORK=1",
        (char *)"PATH=" DEFAULT_PATH,
        NULL,
    };

    pid_t child = fork();
    if (child < 0) {
        close(hook_fd);
        return -1;
    }
    if (child == 0) {
        int null_fd = open("/dev/null", O_RDWR);
        if (null_fd >= 0) {
            (void)dup2(null_fd, STDIN_FILENO);
            (void)dup2(null_fd, STDOUT_FILENO);
            (void)dup2(null_fd, STDERR_FILENO);
        }
        for (int fd = 3; fd < 1024; fd++) {
            if (fd != hook_fd) close(fd);
        }
        execve(fd_path, argv, envp);
        _exit(126);
    }
    close(hook_fd);

    /* Do not implement this wait with a guest-clock sleep. Repair runs before
     * admission specifically while restored timer state is still untrusted.
     * The VMM's host-monotonic admission deadline bounds the whole exchange. */
    int status;
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        errno = ECANCELED;
        return -1;
    }
    return 0;
}

static int repair_clone_entropy(const char *command, char clone_id[33], const char **response,
                                const struct repair_progress *progress) {
    unsigned char nonce[CLONE_REPAIR_NONCE_BYTES];
    struct {
        int entropy_count;
        int buf_size;
        unsigned char buf[CLONE_REPAIR_SEED_BYTES];
    } pool;
    int random_fd = -1;
    int marker = -1;
    int boot_id_file = -1;
    int rc = -1;
    struct timespec host_realtime = {0};
    int protocol_version;
    bool require_hook;

    if (mkdir("/run/tarit", 0700) < 0 && errno != EEXIST) {
        goto out;
    }
    set_clone_repair_stage(progress, "decode");
    if (decode_clone_repair_request(command, nonce, &host_realtime, &protocol_version, &require_hook) < 0) {
        goto out;
    }
    if (protocol_version == 3) {
        set_clone_repair_stage(progress, "clock");
        if (clock_settime(CLOCK_REALTIME, &host_realtime) < 0) goto out;
    }

    pool.entropy_count = (int)(CLONE_REPAIR_SEED_BYTES * 8U);
    pool.buf_size = (int)CLONE_REPAIR_SEED_BYTES;
    memcpy(pool.buf, nonce, CLONE_REPAIR_SEED_BYTES);
    set_clone_repair_stage(progress, "entropy");
    random_fd = open("/dev/random", O_RDWR | O_CLOEXEC);
    if (random_fd < 0 || ioctl(random_fd, RNDADDENTROPY, &pool) < 0 ||
        ioctl(random_fd, RNDRESEEDCRNG, 0) < 0) {
        goto out;
    }
    close(random_fd);
    random_fd = -1;
    set_clone_repair_stage(progress, "identity");

    /* The clone ID is a separate, non-secret part of the host nonce. Echoing
     * it proves that the exact repair request was consumed before admission. */
    for (size_t i = 0; i < CLONE_REPAIR_ID_BYTES; i++) {
        static const char hex[] = "0123456789abcdef";
        unsigned char value = nonce[CLONE_REPAIR_SEED_BYTES + i];
        clone_id[i * 2] = hex[value >> 4];
        clone_id[i * 2 + 1] = hex[value & 0x0fU];
    }
    clone_id[32] = '\0';

    marker = open("/run/tarit/clone-id", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (marker < 0 || write_all(marker, clone_id, 32) < 0 || write_all(marker, "\n", 1) < 0) {
        goto out;
    }
    close(marker);
    marker = -1;

    char boot_id[38];
    int boot_id_len = snprintf(boot_id, sizeof(boot_id),
                               "%.8s-%.4s-%.4s-%.4s-%.12s\n", clone_id,
                               clone_id + 8, clone_id + 12, clone_id + 16,
                               clone_id + 20);
    if (boot_id_len != 37) {
        errno = EOVERFLOW;
        goto out;
    }
    boot_id_file = open("/run/tarit/boot-id", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0444);
    if (boot_id_file < 0 || write_all(boot_id_file, boot_id, (size_t)boot_id_len) < 0 ||
        fsync(boot_id_file) < 0) {
        goto out;
    }
    close(boot_id_file);
    boot_id_file = -1;
    set_clone_repair_stage(progress, "boot-id");

    /* A kernel boot_id is immutable and remains captured in VM RAM. Overlay it
     * with this incarnation ID before admission. On descendants the existing
     * bind mount observes the rewritten tmpfs inode, so mounts do not stack. */
    char current_boot_id[38];
    int current = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
    ssize_t current_len = current >= 0 ? read(current, current_boot_id, sizeof(current_boot_id)) : -1;
    if (current >= 0) close(current);
    if (current_len != boot_id_len || memcmp(current_boot_id, boot_id, (size_t)boot_id_len) != 0) {
        if (mount("/run/tarit/boot-id", "/proc/sys/kernel/random/boot_id", NULL, MS_BIND, NULL) < 0 ||
            mount(NULL, "/proc/sys/kernel/random/boot_id", NULL,
                  MS_BIND | MS_REMOUNT | MS_RDONLY, NULL) < 0) {
            goto out;
        }
    }
    set_clone_repair_stage(progress, "userspace");
    if (run_post_fork_hook(clone_id, require_hook) < 0) {
        goto out;
    }
    *response = require_hook ? CLONE_REPAIR_OK_HOOK :
                protocol_version == 3 ? CLONE_REPAIR_OK_V3 : CLONE_REPAIR_OK_V2;
    set_clone_repair_stage(progress, "complete");
    rc = 0;

out:
    {
        int saved_errno = errno;
        if (random_fd >= 0) close(random_fd);
        if (marker >= 0) close(marker);
        if (boot_id_file >= 0) close(boot_id_file);
        memset(nonce, 0, sizeof(nonce));
        memset(&pool, 0, sizeof(pool));
        errno = saved_errno;
    }
    return rc;
}
#endif

static int serial_write(int fd, const void *buf, size_t len) {
    if (write_all(fd, buf, len) < 0) {
        return -1;
    }
    /* Drain only real ttys; on a vsock socket tcdrain returns ENOTTY and the
     * bytes are already handed to the transport, so that is not an error. */
    while (tcdrain(fd) < 0) {
        if (errno == EINTR) {
            continue;
        }
        if (errno == ENOTTY || errno == EINVAL || errno == ENOSYS) {
            break;
        }
        return -1;
    }
    return 0;
}

static void serial_printf(int fd, const char *fmt, ...) {
    char buf[128];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n < 0) {
        return;
    }
    if ((size_t)n >= sizeof(buf)) {
        n = (int)sizeof(buf) - 1;
    }
    (void)serial_write(fd, buf, (size_t)n);
}

#ifdef __linux__
/* Mount one pseudo-filesystem, creating its mountpoint first. Best-effort. */
static void mount_pseudo(const char *src, const char *target, const char *fstype,
                         unsigned long flags, const void *data) {
    (void)mkdir(target, 0755);
    (void)mount(src, target, fstype, flags, data);
}

/* Ensure an essential device node exists (fallback when devtmpfs is absent). */
static void ensure_node(const char *path, mode_t mode, unsigned major, unsigned minor) {
    if (access(path, F_OK) == 0) {
        return;
    }
    (void)mknod(path, mode, makedev(major, minor));
}

/* Some small kernels expose the block devices through sysfs but provide only
 * a plain tmpfs at /dev. devtmpfs and tmpfs have the same statfs magic, so the
 * fallback above cannot safely infer that device nodes were populated. Build
 * the missing block nodes from the kernel-owned sysfs class instead. */
static void ensure_block_nodes(void) {
    DIR *directory = opendir("/sys/class/block");
    if (directory == NULL) {
        return;
    }
    struct dirent *entry;
    while ((entry = readdir(directory)) != NULL) {
        const char *name = entry->d_name;
        if (name[0] == '.' || strchr(name, '/') != NULL || strlen(name) > 127U) {
            continue;
        }
        char sysfs_path[256];
        char device_path[256];
        if (snprintf(sysfs_path, sizeof(sysfs_path), "/sys/class/block/%s/dev", name) < 0 ||
            snprintf(device_path, sizeof(device_path), "/dev/%s", name) < 0) {
            continue;
        }
        FILE *device = fopen(sysfs_path, "re");
        if (device == NULL) {
            continue;
        }
        unsigned device_major = 0;
        unsigned device_minor = 0;
        int parsed = fscanf(device, "%u:%u", &device_major, &device_minor);
        fclose(device);
        if (parsed == 2) {
            ensure_node(device_path, S_IFBLK | 0600, device_major, device_minor);
        }
    }
    closedir(directory);
}

/* devtmpfs and tmpfs share TMPFS_MAGIC. At this early PID-1 boundary, an
 * existing tmpfs mount on /dev is the kernel's CONFIG_DEVTMPFS_MOUNT result;
 * the OCI rootfs cannot have established a mount before init runs. */
static bool dev_filesystem_is_mounted(void) {
    struct statfs state;
    return statfs("/dev", &state) == 0 &&
           (unsigned long)state.f_type == 0x01021994UL;
}

/* PID 1 setup for booting an OCI-derived (initless) rootfs directly: bring up
 * the pseudo-filesystems a normal init would, so /dev/urandom, /dev/null, /proc
 * etc. exist for the workload (node reads /dev/urandom at startup). Must run
 * before we open the serial device, since /dev/ttyS0 lives on devtmpfs. */
/* As PID 1 nothing else brings up loopback, and sandboxed programs talk to
 * their own local servers over 127.0.0.1. The kernel assigns 127.0.0.1/8 and
 * ::1 when the interface comes up. */
static void bring_up_loopback(void) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return;
    }
    struct ifreq request;
    memset(&request, 0, sizeof(request));
    strncpy(request.ifr_name, "lo", IFNAMSIZ - 1);
    if (ioctl(fd, SIOCGIFFLAGS, &request) == 0 && (request.ifr_flags & IFF_UP) == 0) {
        request.ifr_flags = (short)(request.ifr_flags | IFF_UP | IFF_RUNNING);
        (void)ioctl(fd, SIOCSIFFLAGS, &request);
    }
    close(fd);
}

static void setup_as_init(void) {
    mount_pseudo("proc", "/proc", "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);
    mount_pseudo("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);
    /* devtmpfs auto-populates /dev with the kernel's device nodes (ttyS0,
     * null, urandom, ...). If the kernel lacks devtmpfs, fall back to a tmpfs
     * plus the handful of nodes programs actually need. */
    if (mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, "mode=0755") != 0 &&
        !dev_filesystem_is_mounted()) {
        mount_pseudo("tmpfs", "/dev", "tmpfs", MS_NOSUID, "mode=0755");
    }
    ensure_node("/dev/null", S_IFCHR | 0666, 1, 3);
    ensure_node("/dev/zero", S_IFCHR | 0666, 1, 5);
    ensure_node("/dev/full", S_IFCHR | 0666, 1, 7);
    ensure_node("/dev/random", S_IFCHR | 0666, 1, 8);
    ensure_node("/dev/urandom", S_IFCHR | 0666, 1, 9);
    ensure_node("/dev/tty", S_IFCHR | 0666, 5, 0);
    ensure_node("/dev/console", S_IFCHR | 0600, 5, 1);
    ensure_node("/dev/ttyS0", S_IFCHR | 0660, 4, 64);
    ensure_block_nodes();
    mount_pseudo("devpts", "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC, "mode=0620,gid=5");
    mount_pseudo("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755");
    mount_pseudo("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777");
    bring_up_loopback();

    /* Give children a usable PATH regardless of the image's shell profile. */
    if (getenv("PATH") == NULL) {
        setenv("PATH", DEFAULT_PATH, 1);
    }
}
#else
static void setup_as_init(void) {
    if (getenv("PATH") == NULL) {
        setenv("PATH", DEFAULT_PATH, 1);
    }
}
#endif

static void make_raw(int fd) {
    struct termios tio;
    if (tcgetattr(fd, &tio) < 0) {
        return;
    }

    tio.c_iflag &= (tcflag_t)~(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
    tio.c_oflag &= (tcflag_t)~OPOST;
    tio.c_lflag &= (tcflag_t)~(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    tio.c_cflag &= (tcflag_t)~(CSIZE | PARENB);
    tio.c_cflag |= CS8 | CREAD | CLOCAL;
    tio.c_cc[VMIN] = 1;
    tio.c_cc[VTIME] = 0;

    (void)tcsetattr(fd, TCSANOW, &tio);
}

static int open_serial(void) {
    /* VMM_AGENT_SERIAL names another tty; the agent's tests use a pty. */
    const char *path = getenv("VMM_AGENT_SERIAL");
    int fd = open(path && path[0] ? path : "/dev/ttyS0", O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) {
        fd = open("/dev/console", O_RDWR | O_NOCTTY | O_CLOEXEC);
    }
    if (fd >= 0) {
        make_raw(fd);
    }
    return fd;
}

static int read_line(int fd, char *line, size_t cap) {
    size_t len = 0;
    bool overflow = false;

    for (;;) {
        char c;
        ssize_t n = read(fd, &c, 1);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            /* On the serial tty (raw, VMIN=1) a read returns 0 only once it has
             * been hung up, and then every later read on this descriptor
             * returns 0 at once: retrying it spins a vCPU forever and never
             * reads another byte. That happens at boot when a unit with
             * TTYVHangup= on /dev/console (systemd's console-getty, even one
             * that its ExecCondition= then skips) runs after we opened the
             * tty. Return -1: the caller reopens, and a fresh descriptor
             * reads the tty again. */
            return -1;
        }
        if (c == '\r') {
            continue;
        }
        if (c == '\n') {
            if (cap > 0) {
                line[len] = '\0';
            }
            return overflow ? 1 : 0;
        }
        if (len + 1 < cap) {
            line[len++] = c;
        } else {
            overflow = true;
        }
    }
}

#ifdef __linux__
static int read_line_with_prefix(int fd, const unsigned char *prefix, size_t prefix_len,
                                 char *line, size_t cap, bool ignore_overflow) {
    size_t len = 0;
    bool overflow = false;
    for (size_t i = 0; i < prefix_len; i++) {
        unsigned char c = prefix[i];
        if (c == '\r') {
            continue;
        }
        if (c == '\n') {
            if (cap > 0) {
                line[len] = '\0';
            }
            return overflow ? 1 : 0;
        }
        if (len + 1 < cap) {
            line[len++] = (char)c;
        } else {
            overflow = true;
        }
    }

    for (;;) {
        char c;
        ssize_t n = read(fd, &c, 1);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        if (c == '\r') {
            continue;
        }
        if (c == '\n') {
            if (cap > 0) {
                line[len] = '\0';
            }
            return overflow ? 1 : 0;
        }
        if (len + 1 < cap) {
            line[len++] = c;
        } else {
            overflow = true;
        }
        if (overflow && !ignore_overflow) {
            return 1;
        }
    }
}
#endif

static int status_to_exit_code(int status) {
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return 128 + WTERMSIG(status);
    }
    return 1;
}

static int wait_for_child(pid_t pid) {
    int status;
    for (;;) {
        if (waitpid(pid, &status, 0) >= 0) {
            return status_to_exit_code(status);
        }
        if (errno != EINTR) {
            return 127;
        }
    }
}

#ifdef __linux__
#define MEMORY_ONLINE_PREFIX "VMM_MEMORY_ONLINE_V1:"
#define MEMORY_ONLINE_OK "TARIT_MEMORY_ONLINE_V1_OK"
/* Read-only acknowledgement: the VMM decides the aperture and target. Never
 * probe or write arbitrary guest physical addresses from the agent. */
static int memory_online(const char *command) {
    unsigned long long region, requested;
    char extra;
    if (sscanf(command + sizeof(MEMORY_ONLINE_PREFIX) - 1, "%llu:%llu%c",
               &region, &requested, &extra) != 2 || region == 0 ||
        region > (64ULL << 30) || requested > region ||
        region % (128ULL << 20) || requested % (128ULL << 20)) return -1;
    FILE *f = fopen("/sys/devices/system/memory/block_size_bytes", "r");
    unsigned long long block = 0;
    if (!f) return -1;
    int parsed = fscanf(f, "%llx", &block);
    fclose(f);
    if (parsed != 1 || block == 0 || block > (128ULL << 20) ||
        (1ULL << 32) % block || region % block) return -1;
    unsigned long long online = 0;
    for (unsigned long long addr = (1ULL << 32); addr < (1ULL << 32) + region; addr += block) {
        char path[128], state[32];
        snprintf(path, sizeof(path), "/sys/devices/system/memory/memory%llu/state", addr / block);
        f = fopen(path, "r");
        if (!f) continue;
        if (fscanf(f, "%31s", state) == 1 && strcmp(state, "online") == 0) online += block;
        fclose(f);
    }
    return online >= requested ? 0 : -1;
}
#endif

#ifdef __linux__
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif

/* Wait for the command to exit while watching the host connection. A command
 * can close its output and keep running (`exec >/dev/null 2>&1; sleep 600`);
 * the host must still be able to abandon it. Returns the exit code, or -1
 * with *host_gone set once the host has dropped the connection. A pidfd
 * wakes the wait the moment the child exits; without one (kernels before
 * 5.3) the child is checked every 20 ms. */
static int wait_for_child_or_host(pid_t pid, int host_fd, bool *host_gone) {
    int pidfd = (int)syscall(SYS_pidfd_open, pid, 0);
    for (;;) {
        int status;
        pid_t reaped = waitpid(pid, &status, WNOHANG);
        if (reaped == pid) {
            if (pidfd >= 0) {
                close(pidfd);
            }
            return status_to_exit_code(status);
        }
        if (reaped < 0 && errno != EINTR) {
            if (pidfd >= 0) {
                close(pidfd);
            }
            return 127;
        }
        struct pollfd pfds[2];
        pfds[0].fd = host_fd;
        pfds[0].events = POLLRDHUP;
        pfds[0].revents = 0;
        pfds[1].fd = pidfd;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        int prc = poll(pfds, pidfd >= 0 ? 2 : 1, pidfd >= 0 ? -1 : 20);
        if (prc < 0 && errno != EINTR) {
            if (pidfd >= 0) {
                close(pidfd);
            }
            return wait_for_child(pid);
        }
        if (prc > 0 && (pfds[0].revents & (POLLRDHUP | POLLHUP | POLLERR))) {
            if (pidfd >= 0) {
                close(pidfd);
            }
            *host_gone = true;
            return -1;
        }
    }
}
#endif

/* Called only in a freshly forked command child, after stdio is installed. */
static void prepare_command_child(bool terminal_stdin) {
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = SIG_DFL;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGPIPE, &action, NULL) < 0) _exit(127);
    sigset_t unblock;
    sigemptyset(&unblock);
    sigaddset(&unblock, SIGPIPE);
    if (sigprocmask(SIG_UNBLOCK, &unblock, NULL) < 0) _exit(127);
    if (!terminal_stdin) {
        int null_fd = open("/dev/null", O_RDONLY);
        if (null_fd < 0 || dup2(null_fd, STDIN_FILENO) < 0) _exit(127);
        if (null_fd > STDERR_FILENO) close(null_fd);
    }
#ifdef __linux__
#ifdef SYS_close_range
    if (syscall(SYS_close_range, 3U, ~0U, 0U) == 0) return;
#endif
#endif
    /* Support older guest kernels without close_range. Fail closed if the
     * descriptor inventory is unavailable rather than leak a control socket. */
#ifdef __linux__
    DIR *fds = opendir("/proc/self/fd");
#else
    DIR *fds = opendir("/dev/fd");
#endif
    if (fds == NULL) _exit(127);
    int inventory_fd = dirfd(fds);
    struct dirent *entry;
    while ((entry = readdir(fds)) != NULL) {
        char *end = NULL;
        long fd = strtol(entry->d_name, &end, 10);
        if (end != entry->d_name && *end == '\0' && fd > STDERR_FILENO && fd != inventory_fd) {
            close((int)fd);
        }
    }
    closedir(fds);
}

/* Run a command in the exec child. Commands go through /bin/sh so pipes,
 * redirects and quoting work. Images without a shell (distroless, scratch)
 * still run plain commands: the line is split on spaces and tabs and
 * executed directly from PATH. Returns only if nothing could be executed. */
static void exec_command(const char *command) {
    execl("/bin/sh", "sh", "-c", command, (char *)NULL);
    if (errno != ENOENT) {
        return;
    }
    char *line = strdup(command);
    if (line == NULL) {
        return;
    }
    /* A line of n bytes holds at most n/2 + 1 words, so every argument fits:
     * a command must never run with some of its arguments dropped. */
    char **argv = calloc(strlen(line) / 2 + 2, sizeof(char *));
    if (argv == NULL) {
        free(line);
        return;
    }
    size_t argc = 0;
    for (char *save = NULL, *word = strtok_r(line, " \t", &save); word != NULL;
         word = strtok_r(NULL, " \t", &save)) {
        argv[argc++] = word;
    }
    argv[argc] = NULL;
    if (argc > 0) {
        execvp(argv[0], argv);
    }
    free(argv);
    free(line);
}

static void run_command(int serial_fd, const char *command) {
    int pipefd[2];
    bool wrote_output = false;
    bool output_ended_with_newline = true;

    (void)serial_write(serial_fd, "VMM_EXEC_START\n", 15);

    /* An empty command is the transport-level readiness probe. It proves the
     * agent can receive and answer requests without requiring /bin/sh, which
     * intentionally does not exist in distroless OCI images. */
    if (command[0] == '\0') {
        serial_printf(serial_fd, "VMM_EXEC_EXIT=%d\n", 0);
        return;
    }
#ifdef __linux__
    if (strncmp(command, MEMORY_ONLINE_PREFIX, sizeof(MEMORY_ONLINE_PREFIX) - 1) == 0) {
        int ready = memory_online(command) == 0;
        if (ready) serial_printf(serial_fd, "%s\n", MEMORY_ONLINE_OK);
        serial_printf(serial_fd, "VMM_EXEC_EXIT=%d\n", ready ? 0 : 1);
        return;
    }
    if (strncmp(command, CLONE_REPAIR_PREFIX_V2, CLONE_REPAIR_PREFIX_V2_LEN) == 0 ||
        strncmp(command, CLONE_REPAIR_PREFIX_V3, CLONE_REPAIR_PREFIX_V3_LEN) == 0) {
        char clone_id[33];
        const char *marker;
        if (repair_clone_entropy(command, clone_id, &marker, NULL) == 0) {
            serial_printf(serial_fd, "%s %s\n", marker, clone_id);
            serial_printf(serial_fd, "VMM_EXEC_EXIT=%d\n", 0);
        } else {
            serial_printf(serial_fd, "vmm-agent: clone repair failed: %s\n", strerror(errno));
            serial_printf(serial_fd, "VMM_EXEC_EXIT=%d\n", 1);
        }
        return;
    }
#endif

    if (pipe(pipefd) < 0) {
        serial_printf(serial_fd, "vmm-agent: pipe failed: %s\n", strerror(errno));
        serial_printf(serial_fd, "VMM_EXEC_EXIT=%d\n", 127);
        return;
    }

    pid_t pid = fork();
    if (pid < 0) {
        serial_printf(serial_fd, "vmm-agent: fork failed: %s\n", strerror(errno));
        close(pipefd[0]);
        close(pipefd[1]);
        serial_printf(serial_fd, "VMM_EXEC_EXIT=%d\n", 127);
        return;
    }

    if (pid == 0) {
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0 || dup2(pipefd[1], STDERR_FILENO) < 0) {
            _exit(127);
        }
        close(pipefd[1]);
        prepare_command_child(false);
        exec_command(command);
        _exit(127);
    }

    close(pipefd[1]);

    for (;;) {
        char buf[1024];
        ssize_t n = read(pipefd[0], buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            serial_printf(serial_fd, "vmm-agent: read failed: %s\n", strerror(errno));
            break;
        }
        if (n == 0) {
            break;
        }
        wrote_output = true;
        output_ended_with_newline = (buf[n - 1] == '\n');
        (void)serial_write(serial_fd, buf, (size_t)n);
    }

    close(pipefd[0]);
    int exit_code = wait_for_child(pid);

    if (wrote_output && !output_ended_with_newline) {
        (void)serial_write(serial_fd, "\n", 1);
    }
    serial_printf(serial_fd, "VMM_EXEC_EXIT=%d\n", exit_code);
}

static void run_probe(int serial_fd, const char *token) {
    if (strlen(token) != 16U) {
        return;
    }
    for (size_t i = 0; i < 16U; i++) {
        unsigned char c = (unsigned char)token[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return;
        }
    }
    /* Current hosts consume the first response; old hosts ignore it and
     * consume the second. Both are nonce-bound, so a leftover legacy reply
     * cannot satisfy a subsequent probe. */
    serial_printf(serial_fd, "VMM_PROBE_OK:%s:TRANSPORT=2\n", token);
    serial_printf(serial_fd, "VMM_PROBE_OK:%s\n", token);
}

#ifdef __linux__
static void write_be64(unsigned char *out, uint64_t value) {
    for (int i = 7; i >= 0; i--) {
        out[i] = (unsigned char)(value & 0xffU);
        value >>= 8;
    }
}

static uint64_t read_be64(const unsigned char *in) {
    uint64_t value = 0;
    for (size_t i = 0; i < 8; i++) {
        value = (value << 8) | (uint64_t)in[i];
    }
    return value;
}

static int write_exec_frame(int fd, uint8_t kind, const void *payload, uint32_t len) {
    unsigned char header[10];
    if (len > EXEC_FRAME_MAX_PAYLOAD) {
        errno = EMSGSIZE;
        return -1;
    }
    memcpy(header, EXEC_FRAME_MAGIC, EXEC_FRAME_MAGIC_LEN);
    header[4] = EXEC_FRAME_VERSION;
    header[5] = kind;
    header[6] = (unsigned char)((len >> 24) & 0xffU);
    header[7] = (unsigned char)((len >> 16) & 0xffU);
    header[8] = (unsigned char)((len >> 8) & 0xffU);
    header[9] = (unsigned char)(len & 0xffU);
    if (write_all(fd, header, sizeof(header)) < 0) {
        return -1;
    }
    if (len > 0 && write_all(fd, payload, len) < 0) {
        return -1;
    }
    return 0;
}

static int send_exec_start(int fd, uint64_t request_id) {
    unsigned char payload[8];
    write_be64(payload, request_id);
    return write_exec_frame(fd, EXEC_FRAME_START, payload, sizeof(payload));
}

static int send_exec_chunk(int fd, uint8_t kind, uint64_t request_id, const void *bytes, uint32_t len) {
    unsigned char *payload = (unsigned char *)malloc(8U + len);
    if (payload == NULL) {
        return -1;
    }
    write_be64(payload, request_id);
    if (len > 0) {
        memcpy(payload + 8, bytes, len);
    }
    int rc = write_exec_frame(fd, kind, payload, 8U + len);
    free(payload);
    return rc;
}

static int send_exec_exit(int fd, uint64_t request_id, int exit_code) {
    unsigned char payload[12];
    write_be64(payload, request_id);
    payload[8] = (unsigned char)((exit_code >> 24) & 0xff);
    payload[9] = (unsigned char)((exit_code >> 16) & 0xff);
    payload[10] = (unsigned char)((exit_code >> 8) & 0xff);
    payload[11] = (unsigned char)(exit_code & 0xff);
    return write_exec_frame(fd, EXEC_FRAME_EXIT, payload, sizeof(payload));
}

static int read_exec_request_frame(int fd, const unsigned char magic[4], uint64_t *request_id, char **command_out) {
    unsigned char header[6];
    if (memcmp(magic, EXEC_FRAME_MAGIC, EXEC_FRAME_MAGIC_LEN) != 0) {
        errno = EPROTO;
        return -1;
    }
    if (read_exact_fd(fd, header, sizeof(header)) != 0) {
        return -1;
    }
    if (header[0] != EXEC_FRAME_VERSION || header[1] != EXEC_FRAME_REQUEST) {
        errno = EPROTO;
        return -1;
    }
    uint32_t len = ((uint32_t)header[2] << 24) | ((uint32_t)header[3] << 16) |
                   ((uint32_t)header[4] << 8) | (uint32_t)header[5];
    if (len < 12U || len > EXEC_FRAME_MAX_PAYLOAD) {
        errno = EMSGSIZE;
        return -1;
    }
    unsigned char *payload = (unsigned char *)malloc(len + 1U);
    if (payload == NULL) {
        return -1;
    }
    int rc = read_exact_fd(fd, payload, len);
    if (rc != 0) {
        free(payload);
        return -1;
    }
    *request_id = read_be64(payload);
    uint32_t command_len = ((uint32_t)payload[8] << 24) | ((uint32_t)payload[9] << 16) |
                           ((uint32_t)payload[10] << 8) | (uint32_t)payload[11];
    if (command_len != len - 12U) {
        free(payload);
        errno = EPROTO;
        return -1;
    }
    payload[len] = '\0';
    *command_out = (char *)payload;
    memmove(*command_out, payload + 12, command_len);
    (*command_out)[command_len] = '\0';
    return 0;
}

static void run_command_chunked(int fd, uint64_t request_id, const char *command) {
    int stdout_pipe[2] = { -1, -1 };
    int stderr_pipe[2] = { -1, -1 };
    if (send_exec_start(fd, request_id) < 0) {
        return;
    }
    /* Keep readiness independent of guest shell/userspace availability. */
    if (command[0] == '\0') {
        (void)send_exec_exit(fd, request_id, 0);
        return;
    }
    if (strncmp(command, MEMORY_ONLINE_PREFIX, sizeof(MEMORY_ONLINE_PREFIX) - 1) == 0) {
        int ready = memory_online(command) == 0;
        if (ready) (void)send_exec_chunk(fd, EXEC_FRAME_STDOUT, request_id,
                                       MEMORY_ONLINE_OK, sizeof(MEMORY_ONLINE_OK) - 1);
        (void)send_exec_exit(fd, request_id, ready ? 0 : 1);
        return;
    }
    if (strncmp(command, CLONE_REPAIR_PREFIX_V2, CLONE_REPAIR_PREFIX_V2_LEN) == 0 ||
        strncmp(command, CLONE_REPAIR_PREFIX_V3, CLONE_REPAIR_PREFIX_V3_LEN) == 0) {
        char clone_id[33];
        const char *marker;
        const struct repair_progress progress = { .fd = fd, .request_id = request_id };
        if (repair_clone_entropy(command, clone_id, &marker, &progress) == 0) {
            char response[96];
            int len = snprintf(response, sizeof(response), "%s %s\n", marker, clone_id);
            if (len > 0 && (size_t)len < sizeof(response)) {
                (void)send_exec_chunk(fd, EXEC_FRAME_STDOUT, request_id, response, (uint32_t)len);
                (void)send_exec_exit(fd, request_id, 0);
                return;
            }
            errno = EOVERFLOW;
        }
        char message[160];
        int len = snprintf(message, sizeof(message), "vmm-agent: clone repair failed: %s\n",
                           strerror(errno));
        if (len > 0 && (size_t)len < sizeof(message)) {
            (void)send_exec_chunk(fd, EXEC_FRAME_STDERR, request_id, message, (uint32_t)len);
        }
        (void)send_exec_exit(fd, request_id, 1);
        return;
    }
    if (pipe(stdout_pipe) < 0 || pipe(stderr_pipe) < 0) {
        char message[128];
        snprintf(message, sizeof(message), "vmm-agent: pipe failed: %s", strerror(errno));
        (void)send_exec_chunk(fd, EXEC_FRAME_STDERR, request_id, message, (uint32_t)strlen(message));
        (void)send_exec_chunk(fd, EXEC_FRAME_STDERR, request_id, "\n", 1U);
        (void)send_exec_exit(fd, request_id, 127);
        if (stdout_pipe[0] >= 0) close(stdout_pipe[0]);
        if (stdout_pipe[1] >= 0) close(stdout_pipe[1]);
        if (stderr_pipe[0] >= 0) close(stderr_pipe[0]);
        if (stderr_pipe[1] >= 0) close(stderr_pipe[1]);
        return;
    }

    pid_t pid = fork();
    if (pid < 0) {
        char message[128];
        snprintf(message, sizeof(message), "vmm-agent: fork failed: %s", strerror(errno));
        (void)send_exec_chunk(fd, EXEC_FRAME_STDERR, request_id, message, (uint32_t)strlen(message));
        (void)send_exec_chunk(fd, EXEC_FRAME_STDERR, request_id, "\n", 1U);
        (void)send_exec_exit(fd, request_id, 127);
        close(stdout_pipe[0]);
        close(stdout_pipe[1]);
        close(stderr_pipe[0]);
        close(stderr_pipe[1]);
        return;
    }

    if (pid == 0) {
        /* Own process group, so a command the host abandoned can be killed
         * with everything it started in the foreground. */
        (void)setpgid(0, 0);
        close(stdout_pipe[0]);
        close(stderr_pipe[0]);
        if (dup2(stdout_pipe[1], STDOUT_FILENO) < 0 || dup2(stderr_pipe[1], STDERR_FILENO) < 0) {
            _exit(127);
        }
        close(stdout_pipe[1]);
        close(stderr_pipe[1]);
        prepare_command_child(false);
        exec_command(command);
        _exit(127);
    }

    (void)setpgid(pid, pid);
    close(stdout_pipe[1]);
    close(stderr_pipe[1]);

    /* Also watch the host connection. A host-side timeout drops it; without
     * noticing, the agent would keep waiting on the command and every later
     * exec (and a clone's entropy repair) would queue behind it. */
    struct pollfd pfds[3];
    pfds[0].fd = stdout_pipe[0];
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;
    pfds[1].fd = stderr_pipe[0];
    pfds[1].events = POLLIN;
    pfds[1].revents = 0;
    pfds[2].fd = fd;
    pfds[2].events = POLLRDHUP;
    pfds[2].revents = 0;
    bool host_gone = false;

    while (!host_gone && (pfds[0].fd >= 0 || pfds[1].fd >= 0)) {
        int prc = poll(pfds, 3, -1);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (pfds[2].revents & (POLLRDHUP | POLLHUP | POLLERR)) {
            host_gone = true;
            break;
        }
        for (size_t i = 0; i < 2; i++) {
            if (pfds[i].fd < 0 || !(pfds[i].revents & (POLLIN | POLLHUP | POLLERR))) {
                continue;
            }
            char buf[EXEC_STREAM_CHUNK_BYTES];
            ssize_t n = read(pfds[i].fd, buf, sizeof(buf));
            if (n < 0) {
                if (errno == EINTR || errno == EAGAIN) {
                    continue;
                }
                close(pfds[i].fd);
                pfds[i].fd = -1;
                continue;
            }
            if (n == 0) {
                close(pfds[i].fd);
                pfds[i].fd = -1;
                continue;
            }
            (void)send_exec_chunk(fd, i == 0 ? EXEC_FRAME_STDOUT : EXEC_FRAME_STDERR,
                                  request_id, buf, (uint32_t)n);
        }
    }

    if (stdout_pipe[0] >= 0) {
        close(stdout_pipe[0]);
    }
    if (stderr_pipe[0] >= 0) {
        close(stderr_pipe[0]);
    }
    int exit_code = host_gone ? -1 : wait_for_child_or_host(pid, fd, &host_gone);
    if (host_gone) {
        (void)kill(-pid, SIGKILL);
        (void)wait_for_child(pid);
        return;
    }
    (void)send_exec_exit(fd, request_id, exit_code);
}
#endif

static bool json_get_string_field(const char *json, const char *key, char *out, size_t cap) {
    const char *p = json_value_for_key(json, key);
    if (p == NULL || cap == 0 || *p != '"') {
        return false;
    }
    p++;
    size_t j = 0;
    while (*p != '\0' && *p != '"') {
        char ch = *p++;
        if (ch == '\\') {
            ch = *p++;
            switch (ch) {
            case '"':
            case '\\':
            case '/':
                break;
            case 'b':
                ch = '\b';
                break;
            case 'f':
                ch = '\f';
                break;
            case 'n':
                ch = '\n';
                break;
            case 'r':
                ch = '\r';
                break;
            case 't':
                ch = '\t';
                break;
            default:
                return false;
            }
        }
        if (j + 1 >= cap) {
            return false;
        }
        out[j++] = ch;
    }
    if (*p != '"') {
        return false;
    }
    out[j] = '\0';
    return j > 0;
}

static size_t json_get_string_array(const char *json, const char *key, char out[][64], size_t max_items) {
    const char *p = json_value_for_key(json, key);
    if (p == NULL || *p != '[') {
        return 0;
    }
    p++;
    size_t count = 0;
    for (;;) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            p++;
        }
        if (*p == ']') {
            return count;
        }
        if (*p != '"' || count >= max_items) {
            return 0;
        }
        p++;
        size_t j = 0;
        while (*p != '\0' && *p != '"') {
            char ch = *p++;
            if (ch == '\\') {
                ch = *p++;
                if (!(ch == '"' || ch == '\\' || ch == '/')) {
                    return 0;
                }
            }
            if (j + 1 >= sizeof(out[0])) {
                return 0;
            }
            out[count][j++] = ch;
        }
        if (*p != '"') {
            return 0;
        }
        out[count][j] = '\0';
        count++;
        p++;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            p++;
        }
        if (*p == ',') {
            p++;
            continue;
        }
        if (*p == ']') {
            return count;
        }
        return 0;
    }
}

#ifndef O_NOATIME
#define O_NOATIME 0 /* Linux only */
#endif

/* Whether `path` is a regular file that holds exactly these bytes. Looking
 * leaves its access time alone, which would be a write to the disk as well. */
static bool file_holds(const char *path, const char *text, size_t len) {
    char current[512];
    struct stat st;
    if (len > sizeof(current)) return false;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOATIME);
    if (fd < 0) return false;
    bool same = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size == (off_t)len &&
                read(fd, current, len) == (ssize_t)len && memcmp(current, text, len) == 0;
    close(fd);
    return same;
}

/* Every restore asks for the resolver again, and a clone usually has it from
 * its snapshot. Writing it anyway would cost each clone a flush of its disk
 * and a journal commit a few seconds later, all at the same moment for a pool
 * that was just filled, so a file that already says this is left alone. */
static int write_resolver_file(const char *path, char dns[][64], size_t dns_count) {
    char text[512];
    size_t len = 0;
    for (size_t i = 0; i < dns_count; i++) {
        int n = snprintf(text + len, sizeof(text) - len, "nameserver %s\n", dns[i]);
        if (n < 0 || (size_t)n >= sizeof(text) - len) {
            errno = EOVERFLOW;
            return -1;
        }
        len += (size_t)n;
    }
    if (file_holds(path, text, len)) return 0;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        return -1;
    }
    for (size_t done = 0; done < len;) {
        ssize_t n = write(fd, text + done, len - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            close(fd);
            return -1;
        }
        done += (size_t)n;
    }
    if (fsync(fd) < 0) {
        close(fd);
        return -1;
    }
    return close(fd);
}

/* Set the resolver at `path`. A read-only root cannot hold it, so there a file
 * on /run, `cover`, is mounted over the image's. Later changes reach that file
 * through the mount, so mounts do not stack. An image without a file to cover
 * is left without a resolver, with errno set to EROFS. */
static int set_resolver(const char *path, const char *cover, char dns[][64], size_t dns_count) {
    int rc = write_resolver_file(path, dns, dns_count);
#ifdef __linux__
    if (rc < 0 && errno == EROFS && (rc = write_resolver_file(cover, dns, dns_count)) == 0) {
        rc = mount(cover, path, NULL, MS_BIND, NULL);
        if (rc < 0 && errno == ENOENT) errno = EROFS;
    }
#else
    (void)cover;
#endif
    return rc;
}

static int write_resolv_conf(char dns[][64], size_t dns_count) {
    if (mkdir("/run/tarit", 0700) < 0 && errno != EEXIST) return -1;
    return set_resolver("/etc/resolv.conf", "/run/tarit/resolv.conf", dns, dns_count);
}

/* Append `token` to dns[] when it is a literal IPv4 or IPv6 address. */
static void add_boot_nameserver(char dns[][64], size_t *count, const char *token, size_t len) {
    unsigned char addr[sizeof(struct in6_addr)];
    char text[64];
    if (*count >= 3 || len == 0 || len >= sizeof(text)) return;
    memcpy(text, token, len);
    text[len] = '\0';
    if (inet_pton(AF_INET, text, addr) != 1 && inet_pton(AF_INET6, text, addr) != 1) return;
    if (strcmp(text, "0.0.0.0") == 0) return;
    memcpy(dns[(*count)++], text, len + 1);
}

/* Give a standalone guest a resolver at boot. `tarit.dns=ADDR[,ADDR]` on the
 * kernel command line wins; otherwise use any nameservers the kernel learned
 * from `ip=...:<dns0>:<dns1>` (published in /proc/net/pnp). An image that
 * already ships a usable /etc/resolv.conf is left alone, and the orchestrator
 * later rewrites it through the network repair when it provisions DNS. */
static void configure_boot_dns(void) {
    struct stat st;
    if (stat("/etc/resolv.conf", &st) == 0 && st.st_size > 0) return;
    char dns[3][64];
    size_t count = 0;
    char buf[4096];
    int fd = open("/proc/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        buf[n > 0 ? n : 0] = '\0';
        for (char *word = strtok(buf, " \n"); word != NULL; word = strtok(NULL, " \n")) {
            if (strncmp(word, "tarit.dns=", 10) != 0) continue;
            for (char *item = word + 10; *item != '\0';) {
                size_t len = strcspn(item, ",");
                add_boot_nameserver(dns, &count, item, len);
                item += len + (item[len] == ',');
            }
        }
    }
    if (count == 0) {
        FILE *pnp = fopen("/proc/net/pnp", "re");
        char line[128];
        while (pnp != NULL && fgets(line, sizeof(line), pnp) != NULL) {
            if (strncmp(line, "nameserver ", 11) == 0) {
                add_boot_nameserver(dns, &count, line + 11, strcspn(line + 11, " \n"));
            }
        }
        if (pnp != NULL) fclose(pnp);
    }
    if (count == 0) return;
    /* A dangling symlink (e.g. to systemd-resolved's stub) cannot be written
     * through; replace it with a regular file. */
    if (lstat("/etc/resolv.conf", &st) == 0 && S_ISLNK(st.st_mode)) {
        (void)unlink("/etc/resolv.conf");
    }
    (void)write_resolv_conf(dns, count);
}

#ifdef __linux__
static void init_ipv4_sockaddr(struct sockaddr *address, struct in_addr ipv4) {
    struct sockaddr_in *inet = (struct sockaddr_in *)address;
    memset(address, 0, sizeof(*address));
    inet->sin_family = AF_INET;
    inet->sin_addr = ipv4;
}

static int remove_default_routes(int socket_fd) {
    FILE *routes = fopen("/proc/net/route", "re");
    if (routes == NULL) {
        return -1;
    }

    char line[512];
    if (fgets(line, sizeof(line), routes) == NULL) {
        fclose(routes);
        errno = EIO;
        return -1;
    }
    while (fgets(line, sizeof(line), routes) != NULL) {
        char interface[IFNAMSIZ];
        unsigned long destination;
        unsigned long gateway;
        unsigned int flags;
        unsigned long mask;
        int matched = sscanf(line, "%15s %lx %lx %x %*u %*u %*u %lx",
                             interface, &destination, &gateway, &flags, &mask);
        if (matched != 5 || strcmp(interface, "eth0") != 0 || destination != 0 || mask != 0) {
            continue;
        }

        struct rtentry route;
        memset(&route, 0, sizeof(route));
        struct in_addr zero = {.s_addr = 0};
        struct in_addr gateway_addr = {.s_addr = (in_addr_t)gateway};
        init_ipv4_sockaddr(&route.rt_dst, zero);
        init_ipv4_sockaddr(&route.rt_genmask, zero);
        init_ipv4_sockaddr(&route.rt_gateway, gateway_addr);
        route.rt_flags = (unsigned short)(flags | RTF_UP);
        route.rt_dev = interface;
        if (ioctl(socket_fd, SIOCDELRT, &route) < 0 && errno != ESRCH && errno != ENOENT) {
            int saved_errno = errno;
            fclose(routes);
            errno = saved_errno;
            return -1;
        }
    }
    return fclose(routes);
}

static int default_route_matches(struct in_addr expected_gateway) {
    FILE *routes = fopen("/proc/net/route", "re");
    if (routes == NULL) {
        return -1;
    }
    char line[512];
    if (fgets(line, sizeof(line), routes) == NULL) {
        fclose(routes);
        errno = EIO;
        return -1;
    }

    size_t matches = 0;
    size_t defaults = 0;
    while (fgets(line, sizeof(line), routes) != NULL) {
        char interface[IFNAMSIZ];
        unsigned long destination;
        unsigned long gateway;
        unsigned int flags;
        unsigned long mask;
        int matched = sscanf(line, "%15s %lx %lx %x %*u %*u %*u %lx",
                             interface, &destination, &gateway, &flags, &mask);
        if (matched != 5 || destination != 0 || mask != 0) {
            continue;
        }
        defaults++;
        if (strcmp(interface, "eth0") == 0 &&
            (in_addr_t)gateway == expected_gateway.s_addr &&
            (flags & (RTF_UP | RTF_GATEWAY)) == (RTF_UP | RTF_GATEWAY)) {
            matches++;
        }
    }
    if (fclose(routes) < 0) {
        return -1;
    }
    if (defaults != 1 || matches != 1) {
        errno = EADDRNOTAVAIL;
        return -1;
    }
    return 0;
}

static int guest_ipv4_matches(int socket_fd, struct in_addr expected_address,
                              struct in_addr expected_netmask,
                              struct in_addr expected_gateway) {
    struct ifreq request;
    memset(&request, 0, sizeof(request));
    snprintf(request.ifr_name, sizeof(request.ifr_name), "%s", "eth0");
    if (ioctl(socket_fd, SIOCGIFADDR, &request) < 0 ||
        ((struct sockaddr_in *)&request.ifr_addr)->sin_addr.s_addr != expected_address.s_addr) {
        errno = EADDRNOTAVAIL;
        return -1;
    }
    if (ioctl(socket_fd, SIOCGIFNETMASK, &request) < 0 ||
        ((struct sockaddr_in *)&request.ifr_netmask)->sin_addr.s_addr != expected_netmask.s_addr) {
        errno = EADDRNOTAVAIL;
        return -1;
    }
    if (ioctl(socket_fd, SIOCGIFFLAGS, &request) < 0 || (request.ifr_flags & IFF_UP) == 0) {
        errno = ENETDOWN;
        return -1;
    }
    return default_route_matches(expected_gateway);
}

static int configure_guest_ipv4(const char *addr, uint16_t prefix, const char *gateway) {
    struct in_addr address;
    struct in_addr gateway_addr;
    if (inet_pton(AF_INET, addr, &address) != 1 ||
        inet_pton(AF_INET, gateway, &gateway_addr) != 1) {
        errno = EINVAL;
        return -1;
    }

    int socket_fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (socket_fd < 0) {
        return -1;
    }

    struct ifreq request;
    memset(&request, 0, sizeof(request));
    snprintf(request.ifr_name, sizeof(request.ifr_name), "%s", "eth0");
    init_ipv4_sockaddr(&request.ifr_addr, address);
    if (ioctl(socket_fd, SIOCSIFADDR, &request) < 0) {
        goto fail;
    }

    uint32_t mask_bits = prefix == 0 ? 0U : UINT32_MAX << (32U - prefix);
    struct in_addr netmask = {.s_addr = htonl(mask_bits)};
    init_ipv4_sockaddr(&request.ifr_netmask, netmask);
    if (ioctl(socket_fd, SIOCSIFNETMASK, &request) < 0) {
        goto fail;
    }

    if (ioctl(socket_fd, SIOCGIFFLAGS, &request) < 0) {
        goto fail;
    }
    request.ifr_flags = (short)(request.ifr_flags | IFF_UP);
    if (ioctl(socket_fd, SIOCSIFFLAGS, &request) < 0 || remove_default_routes(socket_fd) < 0) {
        goto fail;
    }

    struct rtentry route;
    memset(&route, 0, sizeof(route));
    struct in_addr zero = {.s_addr = 0};
    init_ipv4_sockaddr(&route.rt_dst, zero);
    init_ipv4_sockaddr(&route.rt_genmask, zero);
    init_ipv4_sockaddr(&route.rt_gateway, gateway_addr);
    route.rt_flags = RTF_UP | RTF_GATEWAY;
    route.rt_dev = request.ifr_name;
    if (ioctl(socket_fd, SIOCADDRT, &route) < 0) {
        goto fail;
    }
    if (guest_ipv4_matches(socket_fd, address, netmask, gateway_addr) < 0) {
        goto fail;
    }

    return close(socket_fd);

fail: {
        int saved_errno = errno;
        close(socket_fd);
        errno = saved_errno;
        return -1;
    }
}
#else
static int configure_guest_ipv4(const char *addr, uint16_t prefix, const char *gateway) {
    (void)addr;
    (void)prefix;
    (void)gateway;
    errno = ENOTSUP;
    return -1;
}
#endif

static void run_guest_network_repair(int serial_fd, const char *json) {
    char addr[64];
    char gateway[64];
    char dns[4][64];
    uint16_t prefix_u16 = 0;
    size_t dns_count = 0;
    struct in_addr ignored;

    (void)serial_write(serial_fd, "VMM_REPAIR_NET_START\n", 21);
    if (!json_get_string_field(json, "addr", addr, sizeof(addr)) ||
        !json_get_u16(json, "prefix", &prefix_u16) ||
        !json_get_string_field(json, "gateway", gateway, sizeof(gateway))) {
        (void)serial_write(serial_fd, "invalid network repair payload\n", 31);
        serial_printf(serial_fd, "VMM_REPAIR_NET_EXIT=%d\n", 64);
        return;
    }
    if (prefix_u16 > 32U ||
        inet_pton(AF_INET, addr, &ignored) != 1 ||
        inet_pton(AF_INET, gateway, &ignored) != 1) {
        (void)serial_write(serial_fd, "invalid IPv4 network repair settings\n", 37);
        serial_printf(serial_fd, "VMM_REPAIR_NET_EXIT=%d\n", 65);
        return;
    }
    dns_count = json_get_string_array(json, "dns_servers", dns, 4);
    for (size_t i = 0; i < dns_count; i++) {
        if (inet_pton(AF_INET, dns[i], &ignored) != 1) {
            (void)serial_write(serial_fd, "invalid DNS server in network repair payload\n", 45);
            serial_printf(serial_fd, "VMM_REPAIR_NET_EXIT=%d\n", 66);
            return;
        }
    }

    if (configure_guest_ipv4(addr, prefix_u16, gateway) < 0) {
        serial_printf(serial_fd, "guest IPv4 repair failed: %s\n", strerror(errno));
        serial_printf(serial_fd, "VMM_REPAIR_NET_EXIT=%d\n", 71);
        return;
    }

    /* A read-only root without the file has no resolver after a boot either,
     * so it is no reason to refuse a restore. */
    if (dns_count > 0 && write_resolv_conf(dns, dns_count) < 0) {
        int error = errno;
        serial_printf(serial_fd, "write /etc/resolv.conf failed: %s\n", strerror(error));
        if (error != EROFS) {
            serial_printf(serial_fd, "VMM_REPAIR_NET_EXIT=%d\n", 74);
            return;
        }
    }

    serial_printf(serial_fd, "VMM_REPAIR_NET_EXIT=%d\n", 0);
}

#ifdef __linux__
/* Dial the host exec channel over vsock (guest -> host CID 2, fixed port). The
 * VMM bridges this to a per-VM host Unix socket the controller accepts on. */
static int vsock_connect_host(void) {
    int fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_vm local;
    memset(&local, 0, sizeof(local));
    local.svm_family = AF_VSOCK;
    local.svm_cid = VMADDR_CID_ANY;
    bool bound = false;
    /* Never fall back to an ephemeral port: the host admits only privileged
     * source ports. Scan on reconnect to avoid a still-closing old binding. */
    for (unsigned int port = 1023; port > 0; port--) {
        if (port == VMM_PTY_VSOCK_PORT || port == VMM_SESSION_VSOCK_PORT) continue;
        local.svm_port = port;
        if (bind(fd, (struct sockaddr *)&local, sizeof(local)) == 0) {
            bound = true;
            break;
        }
        if (errno != EADDRINUSE) break;
    }
    if (!bound) {
        int error = errno;
        close(fd);
        errno = error;
        return -1;
    }
    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = VMADDR_CID_HOST; /* 2 */
    addr.svm_port = VMM_EXEC_VSOCK_PORT;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void sleep_us(unsigned int usec) {
    struct timespec ts;
    ts.tv_sec = (time_t)(usec / 1000000U);
    ts.tv_nsec = (long)(usec % 1000000U) * 1000L;
    while (nanosleep(&ts, &ts) < 0 && errno == EINTR) {
    }
}

static int read_exact_fd(int fd, void *buf, size_t len) {
    unsigned char *p = (unsigned char *)buf;
    while (len > 0) {
        ssize_t n = read(fd, p, len);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return 1;
        }
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

static int read_pty_frame(int fd, uint8_t *type, unsigned char **payload, uint32_t *len) {
    unsigned char header[5];
    int rc = read_exact_fd(fd, header, sizeof(header));
    if (rc != 0) {
        return rc;
    }

    *type = header[0];
    *len = ((uint32_t)header[1] << 24) | ((uint32_t)header[2] << 16) |
           ((uint32_t)header[3] << 8) | (uint32_t)header[4];
    if (*len > PTY_MAX_FRAME_LEN) {
        errno = EMSGSIZE;
        return -1;
    }

    *payload = (unsigned char *)malloc((size_t)*len + 1U);
    if (*payload == NULL) {
        return -1;
    }
    rc = read_exact_fd(fd, *payload, *len);
    if (rc != 0) {
        free(*payload);
        *payload = NULL;
        return rc;
    }
    (*payload)[*len] = '\0';
    return 0;
}

static int write_pty_frame(int fd, uint8_t type, const void *payload, uint32_t len) {
    unsigned char header[5];
    header[0] = type;
    header[1] = (unsigned char)((len >> 24) & 0xffU);
    header[2] = (unsigned char)((len >> 16) & 0xffU);
    header[3] = (unsigned char)((len >> 8) & 0xffU);
    header[4] = (unsigned char)(len & 0xffU);
    if (write_all(fd, header, sizeof(header)) < 0) {
        return -1;
    }
    if (len > 0 && write_all(fd, payload, len) < 0) {
        return -1;
    }
    return 0;
}

static int send_pty_error(int fd, const char *msg) {
    return write_pty_frame(fd, PTY_FRAME_ERROR, msg, (uint32_t)strlen(msg));
}

static int send_pty_exit(int fd, int exit_code) {
    char json[64];
    int n = snprintf(json, sizeof(json), "{\"exit_code\":%d}", exit_code);
    if (n < 0) {
        return -1;
    }
    if ((size_t)n >= sizeof(json)) {
        n = (int)sizeof(json) - 1;
    }
    return write_pty_frame(fd, PTY_FRAME_EXIT, json, (uint32_t)n);
}

static const char *json_value_for_key(const char *json, const char *key) {
    char needle[32];
    int n = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (n < 0 || (size_t)n >= sizeof(needle)) {
        return NULL;
    }
    const char *p = strstr(json, needle);
    if (p == NULL) {
        return NULL;
    }
    p = strchr(p + n, ':');
    if (p == NULL) {
        return NULL;
    }
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        p++;
    }
    return p;
}

static bool json_get_u16(const char *json, const char *key, uint16_t *out) {
    const char *p = json_value_for_key(json, key);
    if (p == NULL) {
        return false;
    }
    char *end = NULL;
    unsigned long v = strtoul(p, &end, 10);
    if (end == p || v > 65535UL) {
        return false;
    }
    *out = (uint16_t)v;
    return true;
}

static char *json_get_shell(const char *json) {
    const char *p = json_value_for_key(json, "shell");
    if (p == NULL || strncmp(p, "null", 4) == 0) {
        return NULL;
    }
    if (*p != '"') {
        return NULL;
    }
    p++;

    size_t cap = strlen(p) + 1U;
    char *out = (char *)malloc(cap);
    if (out == NULL) {
        return NULL;
    }
    size_t j = 0;
    while (*p != '\0' && *p != '"') {
        if (*p == '\\') {
            p++;
            switch (*p) {
            case '"':
            case '\\':
            case '/':
                out[j++] = *p++;
                break;
            case 'b':
                out[j++] = '\b';
                p++;
                break;
            case 'f':
                out[j++] = '\f';
                p++;
                break;
            case 'n':
                out[j++] = '\n';
                p++;
                break;
            case 'r':
                out[j++] = '\r';
                p++;
                break;
            case 't':
                out[j++] = '\t';
                p++;
                break;
            case 'u':
                out[j++] = '?';
                p++;
                for (int i = 0; i < 4 && ((*p >= '0' && *p <= '9') ||
                                           (*p >= 'a' && *p <= 'f') ||
                                           (*p >= 'A' && *p <= 'F'));
                     i++) {
                    p++;
                }
                break;
            case '\0':
                out[j] = '\0';
                return out;
            default:
                out[j++] = *p++;
                break;
            }
        } else {
            out[j++] = *p++;
        }
    }
    out[j] = '\0';
    if (out[0] == '\0') {
        free(out);
        return NULL;
    }
    return out;
}

static void set_pty_winsize(int master_fd, uint16_t cols, uint16_t rows) {
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_col = cols ? cols : 80;
    ws.ws_row = rows ? rows : 24;
    (void)ioctl(master_fd, TIOCSWINSZ, &ws);
}

static void terminate_pty_child(pid_t pid) {
    (void)kill(-pid, SIGHUP);
    (void)kill(pid, SIGHUP);
    (void)wait_for_child(pid);
}

static void drain_pty_output(int fd, int master_fd) {
    for (;;) {
        struct pollfd pfd;
        pfd.fd = master_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, 0);
        if (prc <= 0 || (pfd.revents & (POLLIN | POLLHUP | POLLERR)) == 0) {
            return;
        }
        char buf[4096];
        ssize_t n = read(master_fd, buf, sizeof(buf));
        if (n <= 0) {
            return;
        }
        if (write_pty_frame(fd, PTY_FRAME_DATA, buf, (uint32_t)n) < 0) {
            return;
        }
    }
}

static void relay_pty_session(int fd, int master_fd, pid_t child) {
    for (;;) {
        int status = 0;
        pid_t wr = waitpid(child, &status, WNOHANG);
        if (wr == child) {
            drain_pty_output(fd, master_fd);
            (void)send_pty_exit(fd, status_to_exit_code(status));
            return;
        }

        struct pollfd pfds[2];
        pfds[0].fd = master_fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = fd;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;

        int prc = poll(pfds, 2, 250);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            terminate_pty_child(child);
            return;
        }
        if (prc == 0) {
            continue;
        }

        if ((pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            char buf[4096];
            ssize_t n = read(master_fd, buf, sizeof(buf));
            if (n > 0) {
                if (write_pty_frame(fd, PTY_FRAME_DATA, buf, (uint32_t)n) < 0) {
                    terminate_pty_child(child);
                    return;
                }
            } else if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
                continue;
            } else {
                int exit_code = wait_for_child(child);
                (void)send_pty_exit(fd, exit_code);
                return;
            }
        }

        if ((pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            uint8_t type = 0;
            uint32_t len = 0;
            unsigned char *payload = NULL;
            int rc = read_pty_frame(fd, &type, &payload, &len);
            if (rc != 0) {
                terminate_pty_child(child);
                return;
            }

            if (type == PTY_FRAME_DATA) {
                if (len > 0 && write_all(master_fd, payload, len) < 0) {
                    free(payload);
                    terminate_pty_child(child);
                    return;
                }
            } else if (type == PTY_FRAME_RESIZE) {
                uint16_t cols = 80;
                uint16_t rows = 24;
                (void)json_get_u16((const char *)payload, "cols", &cols);
                (void)json_get_u16((const char *)payload, "rows", &rows);
                set_pty_winsize(master_fd, cols, rows);
            } else if (type == PTY_FRAME_ERROR) {
                free(payload);
                terminate_pty_child(child);
                return;
            }
            free(payload);
        }
    }
}

static void handle_pty_client(int fd) {
    uint8_t type = 0;
    uint32_t len = 0;
    unsigned char *payload = NULL;
    int rc = read_pty_frame(fd, &type, &payload, &len);
    if (rc != 0) {
        return;
    }
    if (type != PTY_FRAME_START) {
        free(payload);
        (void)send_pty_error(fd, "expected START frame");
        return;
    }

    uint16_t cols = 80;
    uint16_t rows = 24;
    (void)json_get_u16((const char *)payload, "cols", &cols);
    (void)json_get_u16((const char *)payload, "rows", &rows);
    char *shell = json_get_shell((const char *)payload);
    free(payload);

    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_col = cols ? cols : 80;
    ws.ws_row = rows ? rows : 24;

    int master_fd = -1;
    int slave_fd = -1;
    if (openpty(&master_fd, &slave_fd, NULL, NULL, &ws) < 0) {
        free(shell);
        (void)send_pty_error(fd, strerror(errno));
        return;
    }

    pid_t pid = fork();
    if (pid < 0) {
        free(shell);
        close(master_fd);
        close(slave_fd);
        (void)send_pty_error(fd, strerror(errno));
        return;
    }

    if (pid == 0) {
        close(master_fd);
        close(fd);
        if (setsid() < 0) {
            _exit(127);
        }
        (void)ioctl(slave_fd, TIOCSCTTY, 0);
        if (dup2(slave_fd, STDIN_FILENO) < 0 || dup2(slave_fd, STDOUT_FILENO) < 0 ||
            dup2(slave_fd, STDERR_FILENO) < 0) {
            _exit(127);
        }
        if (slave_fd > STDERR_FILENO) {
            close(slave_fd);
        }
        prepare_command_child(true);
        if (getenv("PATH") == NULL) {
            setenv("PATH", DEFAULT_PATH, 1);
        }
        const char *chosen = shell;
        if (chosen == NULL || chosen[0] == '\0') {
            chosen = getenv("SHELL");
        }
        if (chosen == NULL || chosen[0] == '\0') {
            chosen = (access("/bin/bash", X_OK) == 0) ? "/bin/bash" : "/bin/sh";
        }
        if (shell != NULL && shell[0] != '\0' && strpbrk(shell, " \t;|&<>()$`\"'*?[]{}~#\\") != NULL) {
            /* Command line, not a bare program path: run via sh -c. */
            execl("/bin/sh", "sh", "-c", shell, (char *)NULL);
            _exit(127);
        }
        execlp(chosen, chosen, (char *)NULL);
        execl("/bin/sh", "sh", (char *)NULL);
        _exit(127);
    }

    close(slave_fd);
    free(shell);
    relay_pty_session(fd, master_fd, pid);
    close(master_fd);
}

static int listen_pty_vsock(void) {
    int fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = VMADDR_CID_ANY;
    addr.svm_port = VMM_PTY_VSOCK_PORT;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    if (listen(fd, 16) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void reap_pty_clients(void) {
    while (waitpid(-1, NULL, WNOHANG) > 0) {
    }
}

static bool pty_peer_is_host(const struct sockaddr_vm *peer, socklen_t peer_len) {
    return peer_len == sizeof(*peer) && peer->svm_family == AF_VSOCK &&
           peer->svm_cid == VMADDR_CID_HOST;
}

static void serve_pty_forever(void) {
    for (;;) {
        int listen_fd = listen_pty_vsock();
        if (listen_fd < 0) {
            sleep_us(VSOCK_RECONNECT_BACKOFF_MAX_US);
            continue;
        }

        for (;;) {
            reap_pty_clients();
            struct pollfd pfd;
            pfd.fd = listen_fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            int prc = poll(&pfd, 1, 1000);
            if (prc < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            if (prc == 0) {
                continue;
            }

            struct sockaddr_vm peer;
            socklen_t peer_len = sizeof(peer);
            memset(&peer, 0, sizeof(peer));
            int fd = accept4(listen_fd, (struct sockaddr *)&peer, &peer_len, SOCK_CLOEXEC);
            if (fd < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                    continue;
                }
                break;
            }

            /* Only the host may request a privileged shell. Guest-local vsock
             * clients must not turn this listener into a privilege escalation. */
            if (!pty_peer_is_host(&peer, peer_len)) {
                close(fd);
                continue;
            }
            pid_t pid = fork();
            if (pid == 0) {
                close(listen_fd);
                handle_pty_client(fd);
                close(fd);
                _exit(0);
            }
            close(fd);
        }

        close(listen_fd);
        sleep_us(VSOCK_RECONNECT_BACKOFF_INITIAL_US);
    }
}

/* ---- Agent sessions ------------------------------------------------------
 *
 * The host opens one stream per operation to VMM_SESSION_VSOCK_PORT and the
 * listener forks a handler for it, so sessions run side by side and none of
 * them waits behind the serialized exec connection. The first frame is OPEN:
 * an operation byte followed by [tag][u32 BE length][value] fields. */

struct session_request {
    uint8_t op;
    char *command;
    char **argv;
    size_t argc;
    char **env;
    size_t envc;
    char *cwd;
    char *path;
    char *path2;
    uint32_t flags;
    uint32_t mode;
    bool has_mode;
    uint64_t offset;
    uint64_t err_offset;
    uint64_t length;
    uint32_t uid;
    bool has_uid;
    uint32_t gid;
    bool has_gid;
    char *exec_id;
    uint32_t wait_ms;
    uint32_t signal;
    bool has_signal;
};

static int read_session_frame(int fd, uint8_t *type, unsigned char **payload, uint32_t *len) {
    unsigned char header[5];
    int rc = read_exact_fd(fd, header, sizeof(header));
    if (rc != 0) {
        return rc;
    }
    *type = header[0];
    *len = ((uint32_t)header[1] << 24) | ((uint32_t)header[2] << 16) |
           ((uint32_t)header[3] << 8) | (uint32_t)header[4];
    if (*len > SESSION_MAX_FRAME_LEN) {
        errno = EMSGSIZE;
        return -1;
    }
    *payload = (unsigned char *)malloc((size_t)*len + 1U);
    if (*payload == NULL) {
        return -1;
    }
    rc = read_exact_fd(fd, *payload, *len);
    if (rc != 0) {
        free(*payload);
        *payload = NULL;
        return rc;
    }
    (*payload)[*len] = '\0';
    return 0;
}

static int send_session_frame(int fd, uint8_t type, const void *payload, uint32_t len) {
    return write_pty_frame(fd, type, payload, len);
}

static void send_session_error(int fd, int error, const char *what) {
    unsigned char payload[4 + 512];
    uint32_t code = error > 0 ? (uint32_t)error : 0U;
    payload[0] = (unsigned char)((code >> 24) & 0xffU);
    payload[1] = (unsigned char)((code >> 16) & 0xffU);
    payload[2] = (unsigned char)((code >> 8) & 0xffU);
    payload[3] = (unsigned char)(code & 0xffU);
    int n = error > 0 ? snprintf((char *)payload + 4, 512, "%s: %s", what, strerror(error))
                      : snprintf((char *)payload + 4, 512, "%s", what);
    if (n < 0) {
        n = 0;
    }
    if (n > 511) {
        n = 511;
    }
    (void)send_session_frame(fd, SESSION_FRAME_ERROR, payload, 4U + (uint32_t)n);
}

static void send_session_u32(int fd, uint8_t type, uint32_t value) {
    unsigned char payload[4];
    payload[0] = (unsigned char)((value >> 24) & 0xffU);
    payload[1] = (unsigned char)((value >> 16) & 0xffU);
    payload[2] = (unsigned char)((value >> 8) & 0xffU);
    payload[3] = (unsigned char)(value & 0xffU);
    (void)send_session_frame(fd, type, payload, sizeof(payload));
}

static void send_session_ok(int fd, uint64_t value) {
    unsigned char payload[8];
    write_be64(payload, value);
    (void)send_session_frame(fd, SESSION_FRAME_OK, payload, sizeof(payload));
}

static uint32_t read_be32(const unsigned char *in) {
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) | ((uint32_t)in[2] << 8) |
           (uint32_t)in[3];
}

/* Copy one text field. A NUL inside it would silently shorten a path or an
 * argument, so it is rejected. */
static char *session_text_field(const unsigned char *value, uint32_t len) {
    if (len > 0 && memchr(value, '\0', len) != NULL) {
        errno = EINVAL;
        return NULL;
    }
    char *copy = (char *)malloc((size_t)len + 1U);
    if (copy == NULL) {
        return NULL;
    }
    if (len > 0) {
        memcpy(copy, value, len);
    }
    copy[len] = '\0';
    return copy;
}

static int session_append(char ***list, size_t *count, char *item) {
    if (item == NULL) {
        return -1;
    }
    if (*count >= SESSION_MAX_LIST_FIELDS) {
        free(item);
        errno = E2BIG;
        return -1;
    }
    /* One spare slot keeps the vector NULL-terminated for execvp. */
    char **grown = (char **)realloc(*list, (*count + 2U) * sizeof(char *));
    if (grown == NULL) {
        free(item);
        return -1;
    }
    grown[*count] = item;
    grown[*count + 1U] = NULL;
    *list = grown;
    *count += 1U;
    return 0;
}

/* Parse an OPEN payload. Unknown tags are skipped so an older agent accepts
 * a newer host's optional fields. Returns 0, or -1 with errno set. The
 * request's strings live until the handler process exits. */
static int parse_session_open(const unsigned char *payload, uint32_t len, struct session_request *req) {
    memset(req, 0, sizeof(*req));
    if (len < 1U) {
        errno = EINVAL;
        return -1;
    }
    req->op = payload[0];
    uint32_t at = 1U;
    while (at < len) {
        if (len - at < 5U) {
            errno = EINVAL;
            return -1;
        }
        uint8_t tag = payload[at];
        uint32_t field_len = read_be32(payload + at + 1U);
        at += 5U;
        if (field_len > len - at) {
            errno = EINVAL;
            return -1;
        }
        const unsigned char *value = payload + at;
        at += field_len;
        char **text = NULL;
        uint32_t *word = NULL;
        bool *seen = NULL;
        switch (tag) {
        case SESSION_FIELD_COMMAND: text = &req->command; break;
        case SESSION_FIELD_CWD: text = &req->cwd; break;
        case SESSION_FIELD_PATH: text = &req->path; break;
        case SESSION_FIELD_PATH2: text = &req->path2; break;
        case SESSION_FIELD_EXEC_ID: text = &req->exec_id; break;
        case SESSION_FIELD_ARG:
            if (session_append(&req->argv, &req->argc, session_text_field(value, field_len)) < 0) {
                return -1;
            }
            continue;
        case SESSION_FIELD_ENV: {
            char *entry = session_text_field(value, field_len);
            if (entry == NULL) {
                return -1;
            }
            char *equals = strchr(entry, '=');
            if (equals == NULL || equals == entry) {
                free(entry);
                errno = EINVAL;
                return -1;
            }
            if (session_append(&req->env, &req->envc, entry) < 0) {
                return -1;
            }
            continue;
        }
        case SESSION_FIELD_FLAGS: word = &req->flags; break;
        case SESSION_FIELD_MODE: word = &req->mode; seen = &req->has_mode; break;
        case SESSION_FIELD_UID: word = &req->uid; seen = &req->has_uid; break;
        case SESSION_FIELD_GID: word = &req->gid; seen = &req->has_gid; break;
        case SESSION_FIELD_WAIT_MS: word = &req->wait_ms; break;
        case SESSION_FIELD_SIGNAL: word = &req->signal; seen = &req->has_signal; break;
        case SESSION_FIELD_OFFSET:
        case SESSION_FIELD_ERR_OFFSET:
        case SESSION_FIELD_LENGTH:
            if (field_len != 8U) {
                errno = EINVAL;
                return -1;
            }
            if (tag == SESSION_FIELD_OFFSET) {
                req->offset = read_be64(value);
            } else if (tag == SESSION_FIELD_ERR_OFFSET) {
                req->err_offset = read_be64(value);
            } else {
                req->length = read_be64(value);
            }
            continue;
        default:
            continue;
        }
        if (text != NULL) {
            free(*text);
            *text = session_text_field(value, field_len);
            if (*text == NULL) {
                return -1;
            }
        } else {
            if (field_len != 4U) {
                errno = EINVAL;
                return -1;
            }
            *word = read_be32(value);
            if (seen != NULL) {
                *seen = true;
            }
        }
    }
    return 0;
}

/* Create `path` and every missing directory above it. */
static int make_directories(const char *path, mode_t mode) {
    size_t len = strlen(path);
    if (len == 0 || len >= PATH_MAX) {
        errno = len == 0 ? EINVAL : ENAMETOOLONG;
        return -1;
    }
    char buf[PATH_MAX];
    memcpy(buf, path, len + 1U);
    for (char *p = buf + 1; *p != '\0'; p++) {
        if (*p != '/') {
            continue;
        }
        *p = '\0';
        if (mkdir(buf, 0755) < 0 && errno != EEXIST) {
            return -1;
        }
        *p = '/';
    }
    if (mkdir(buf, mode) < 0) {
        struct stat st;
        if (errno != EEXIST || stat(buf, &st) < 0) {
            return -1;
        }
        if (!S_ISDIR(st.st_mode)) {
            errno = ENOTDIR;
            return -1;
        }
    }
    return 0;
}

/* Split `path` into the directory that holds it. `dir` has PATH_MAX bytes. */
static int parent_directory(const char *path, char *dir) {
    size_t len = strlen(path);
    if (len == 0 || len >= PATH_MAX) {
        errno = len == 0 ? EINVAL : ENAMETOOLONG;
        return -1;
    }
    const char *slash = strrchr(path, '/');
    if (slash == NULL) {
        memcpy(dir, ".", 2);
    } else if (slash == path) {
        memcpy(dir, "/", 2);
    } else {
        memcpy(dir, path, (size_t)(slash - path));
        dir[slash - path] = '\0';
    }
    return 0;
}

/* Follows symbolic links in the last component of `path`. `out` gets a path
 * whose last component is not a link, or does not exist. A write uses it to
 * replace the file a link points at and keep the link. */
static int resolve_final_links(const char *path, char out[PATH_MAX]) {
    size_t len = strlen(path);
    if (len == 0 || len >= PATH_MAX) {
        errno = len == 0 ? EINVAL : ENAMETOOLONG;
        return -1;
    }
    memcpy(out, path, len + 1);
    for (int followed = 0; ; followed++) {
        char target[PATH_MAX];
        ssize_t n = readlink(out, target, sizeof(target));
        if (n < 0) {
            /* Not a link, or nothing there: the caller's own open reports it. */
            return errno == EINVAL || errno == ENOENT ? 0 : -1;
        }
        if (followed == 40) {
            errno = ELOOP;
            return -1;
        }
        if (n == 0 || (size_t)n >= sizeof(target)) {
            errno = n == 0 ? ENOENT : ENAMETOOLONG;
            return -1;
        }
        target[n] = '\0';
        if (target[0] == '/') {
            memcpy(out, target, (size_t)n + 1);
            continue;
        }
        char dir[PATH_MAX];
        char joined[PATH_MAX];
        if (parent_directory(out, dir) < 0) {
            return -1;
        }
        int written = snprintf(joined, sizeof(joined), "%s/%s", dir, target);
        if (written < 0 || (size_t)written >= sizeof(joined)) {
            errno = ENAMETOOLONG;
            return -1;
        }
        memcpy(out, joined, (size_t)written + 1);
    }
}

/* Tell the session parent why the command could not be started. */
static void report_exec_setup_failure(int status_fd, int stage, int error) {
    int report[2] = { stage, error };
    (void)write_all(status_fd, report, sizeof(report));
    _exit(126);
}

static uint64_t session_now_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) < 0) {
        return 0;
    }
    return (uint64_t)now.tv_sec * 1000U + (uint64_t)now.tv_nsec / 1000000U;
}

static int open_command_pipe(int ends[2]) {
    return pipe2(ends, O_CLOEXEC);
}

static void close_if_open(int *fd) {
    if (*fd >= 0) {
        close(*fd);
        *fd = -1;
    }
}

/* Runs in the forked command child. Never returns. */
static void session_exec_child(const struct session_request *req, bool want_stdin, bool detach,
                               int in_read, int out_write, int err_write, int status_fd) {
    /* Its own session and process group: a signal or a host hangup reaches
     * everything the command started in the foreground. */
    (void)setsid();
    if (want_stdin && dup2(in_read, STDIN_FILENO) < 0) {
        report_exec_setup_failure(status_fd, 0, errno);
    }
    if (detach) {
        const char *log = (req->path != NULL && req->path[0] != '\0') ? req->path : "/dev/null";
        int log_fd = open(log, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        if (log_fd < 0) {
            report_exec_setup_failure(status_fd, 3, errno);
        }
        if (dup2(log_fd, STDOUT_FILENO) < 0 || dup2(log_fd, STDERR_FILENO) < 0) {
            report_exec_setup_failure(status_fd, 3, errno);
        }
    } else if (dup2(out_write, STDOUT_FILENO) < 0 || dup2(err_write, STDERR_FILENO) < 0) {
        report_exec_setup_failure(status_fd, 0, errno);
    }
    if (req->cwd != NULL && req->cwd[0] != '\0' && chdir(req->cwd) < 0) {
        report_exec_setup_failure(status_fd, 1, errno);
    }
    if (req->has_uid || req->has_gid) {
        gid_t gid = req->has_gid ? (gid_t)req->gid : (gid_t)req->uid;
        if (setgroups(0, NULL) < 0 || setgid(gid) < 0) {
            report_exec_setup_failure(status_fd, 2, errno);
        }
        if (req->has_uid && setuid((uid_t)req->uid) < 0) {
            report_exec_setup_failure(status_fd, 2, errno);
        }
    }
    if (getenv("PATH") == NULL) {
        (void)setenv("PATH", DEFAULT_PATH, 1);
    }
    for (size_t i = 0; i < req->envc; i++) {
        if (putenv(req->env[i]) != 0) {
            report_exec_setup_failure(status_fd, 0, errno);
        }
    }
    /* Closes every descriptor above stderr, the status pipe included: the
     * parent reads its end of file as "setup succeeded". */
    prepare_command_child(want_stdin);
    if (req->argc > 0) {
        execvp(req->argv[0], req->argv);
        int error = errno;
        dprintf(STDERR_FILENO, "tarit: %s: %s\n", req->argv[0], strerror(error));
        _exit(error == ENOENT ? 127 : 126);
    }
    exec_command(req->command);
    _exit(127);
}

static void session_exec(int fd, const struct session_request *req) {
    bool detach = (req->flags & SESSION_FLAG_DETACH) != 0;
    bool want_stdin = (req->flags & SESSION_FLAG_STDIN) != 0 && !detach;
    bool has_command = req->command != NULL && req->command[0] != '\0';
    if (has_command == (req->argc > 0)) {
        send_session_error(fd, 0, "exec needs exactly one of a command line and an argument vector");
        return;
    }

    int in_pipe[2] = { -1, -1 };
    int out_pipe[2] = { -1, -1 };
    int err_pipe[2] = { -1, -1 };
    int status_pipe[2] = { -1, -1 };
    if (open_command_pipe(status_pipe) < 0 || (want_stdin && open_command_pipe(in_pipe) < 0) ||
        (!detach && (open_command_pipe(out_pipe) < 0 || open_command_pipe(err_pipe) < 0))) {
        send_session_error(fd, errno, "pipe");
        return;
    }

    pid_t pid = fork();
    if (pid < 0) {
        send_session_error(fd, errno, "fork");
        return;
    }
    if (pid == 0) {
        session_exec_child(req, want_stdin, detach, in_pipe[0], out_pipe[1], err_pipe[1],
                           status_pipe[1]);
    }
    close_if_open(&status_pipe[1]);
    close_if_open(&in_pipe[0]);
    close_if_open(&out_pipe[1]);
    close_if_open(&err_pipe[1]);

    int report[2] = { 0, 0 };
    if (read_exact_fd(status_pipe[0], report, sizeof(report)) == 0) {
        static const char *const stages[] = { "start command", "chdir", "set user", "open log" };
        const char *stage = (report[0] >= 0 && report[0] <= 3) ? stages[report[0]] : stages[0];
        (void)wait_for_child(pid);
        send_session_error(fd, report[1], stage);
        return;
    }
    close_if_open(&status_pipe[0]);
    send_session_u32(fd, SESSION_FRAME_STARTED, (uint32_t)pid);
    if (detach) {
        /* The command keeps running after this handler exits and is reaped by
         * whichever process adopts it (this agent, when it is PID 1). */
        return;
    }

    int in_fd = in_pipe[1];
    int out_fd = out_pipe[0];
    int err_fd = err_pipe[0];
    if (in_fd >= 0) {
        int flags = fcntl(in_fd, F_GETFL);
        if (flags >= 0) {
            (void)fcntl(in_fd, F_SETFL, flags | O_NONBLOCK);
        }
    }
    int pidfd = (int)syscall(SYS_pidfd_open, pid, 0);
    unsigned char *pending = NULL;
    uint32_t pending_len = 0;
    uint32_t pending_off = 0;
    bool stdin_ended = false;
    bool exited = false;
    bool host_gone = false;
    int exit_code = 0;
    uint64_t exited_at_ms = 0;
    char *buf = (char *)malloc(SESSION_CHUNK_BYTES);
    if (buf == NULL) {
        host_gone = true;
    }

    while (!host_gone) {
        if (!exited) {
            int status;
            pid_t reaped = waitpid(pid, &status, WNOHANG);
            if (reaped == pid) {
                exited = true;
                exit_code = status_to_exit_code(status);
            } else if (reaped < 0 && errno != EINTR) {
                exited = true;
                exit_code = 127;
            }
            if (exited) {
                exited_at_ms = session_now_ms();
            }
        }
        if (exited && ((out_fd < 0 && err_fd < 0) ||
                       session_now_ms() - exited_at_ms >= SESSION_EXIT_DRAIN_MAX_MS)) {
            break;
        }
        struct pollfd pfds[5];
        pfds[0].fd = out_fd;
        pfds[0].events = POLLIN;
        pfds[1].fd = err_fd;
        pfds[1].events = POLLIN;
        /* Stop reading host frames while one waits to be written to the
         * command: its stdin pipe is the only buffer between them. */
        pfds[2].fd = fd;
        pfds[2].events = (short)(POLLRDHUP | (pending == NULL ? POLLIN : 0));
        pfds[3].fd = pending != NULL ? in_fd : -1;
        pfds[3].events = POLLOUT;
        pfds[4].fd = exited ? -1 : pidfd;
        pfds[4].events = POLLIN;
        for (size_t i = 0; i < 5; i++) {
            pfds[i].revents = 0;
        }
        /* A command that exits may leave a background process holding its
         * output pipes. Report the exit once they have been quiet for a
         * moment, or after a bounded drain, instead of waiting for that
         * process. Without a pidfd (kernels before 5.3) poll for the exit. */
        int timeout = exited ? SESSION_EXIT_DRAIN_MS : (pidfd >= 0 ? -1 : 20);
        int prc = poll(pfds, 5, timeout);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            host_gone = true;
            break;
        }
        if (prc == 0) {
            if (exited) {
                break;
            }
            continue;
        }

        for (size_t i = 0; i < 2 && !host_gone; i++) {
            if (pfds[i].fd < 0 || (pfds[i].revents & (POLLIN | POLLHUP | POLLERR)) == 0) {
                continue;
            }
            ssize_t n = read(pfds[i].fd, buf, SESSION_CHUNK_BYTES);
            if (n < 0 && (errno == EINTR || errno == EAGAIN)) {
                continue;
            }
            if (n <= 0) {
                close_if_open(i == 0 ? &out_fd : &err_fd);
                continue;
            }
            if (send_session_frame(fd, i == 0 ? SESSION_FRAME_OUT : SESSION_FRAME_ERR, buf,
                                   (uint32_t)n) < 0) {
                host_gone = true;
            }
        }
        if (host_gone) {
            break;
        }

        if (pending != NULL && (pfds[3].revents & (POLLOUT | POLLHUP | POLLERR)) != 0) {
            ssize_t n = write(in_fd, pending + pending_off, pending_len - pending_off);
            if (n > 0) {
                pending_off += (uint32_t)n;
            } else if (n < 0 && errno != EINTR && errno != EAGAIN) {
                /* The command closed its standard input. Discard the rest. */
                pending_off = pending_len;
                close_if_open(&in_fd);
            }
            if (pending_off >= pending_len) {
                free(pending);
                pending = NULL;
                if (stdin_ended) {
                    close_if_open(&in_fd);
                }
            }
        }

        if ((pfds[2].revents & POLLIN) != 0) {
            uint8_t type = 0;
            uint32_t len = 0;
            unsigned char *payload = NULL;
            if (read_session_frame(fd, &type, &payload, &len) != 0) {
                host_gone = true;
                break;
            }
            if (type == SESSION_FRAME_DATA && len > 0 && in_fd >= 0 && !stdin_ended) {
                pending = payload;
                pending_len = len;
                pending_off = 0;
                payload = NULL;
            } else if (type == SESSION_FRAME_END) {
                stdin_ended = true;
                close_if_open(&in_fd);
            } else if (type == SESSION_FRAME_SIGNAL && len == 1U && !exited) {
                int signo = (int)payload[0];
                if (signo >= 1 && signo <= 64) {
                    (void)kill(-pid, signo);
                }
            }
            free(payload);
        } else if ((pfds[2].revents & (POLLRDHUP | POLLHUP | POLLERR)) != 0) {
            host_gone = true;
        }
    }

    free(pending);
    free(buf);
    close_if_open(&in_fd);
    close_if_open(&out_fd);
    close_if_open(&err_fd);
    if (pidfd >= 0) {
        close(pidfd);
    }
    if (host_gone) {
        /* The host gave up (timeout, cancelled request, VM restore). Do not
         * leave the command running with nowhere to send its output. */
        if (!exited) {
            (void)kill(-pid, SIGKILL);
            (void)wait_for_child(pid);
        }
        return;
    }
    send_session_u32(fd, SESSION_FRAME_EXIT, (uint32_t)exit_code);
}

static void session_write_file(int fd, const struct session_request *req) {
    char dir[PATH_MAX];
    char tmp[PATH_MAX];
    char path[PATH_MAX];
    if (req->path == NULL || parent_directory(req->path, dir) < 0) {
        send_session_error(fd, errno ? errno : EINVAL, "write");
        return;
    }
    if ((req->flags & SESSION_FLAG_PARENTS) != 0 && make_directories(dir, 0755) < 0) {
        send_session_error(fd, errno, "create parent directories");
        return;
    }
    /* Write to what a symbolic link points at, beside that file, so the link
     * stays a link and its target is replaced like any other file. Opening
     * the link itself would truncate the target before the upload is in. */
    if (resolve_final_links(req->path, path) < 0 || parent_directory(path, dir) < 0) {
        send_session_error(fd, errno, "write");
        return;
    }
    struct stat before;
    bool existed = lstat(path, &before) == 0;
    if (existed && S_ISDIR(before.st_mode)) {
        send_session_error(fd, EISDIR, "write");
        return;
    }
    /* Replace a regular file atomically, so an interrupted upload leaves the
     * old contents. Write through a device or a FIFO instead of replacing it
     * with a regular file. */
    bool replace = !existed || S_ISREG(before.st_mode);
    int out = -1;
    tmp[0] = '\0';
    if (replace) {
        int n = snprintf(tmp, sizeof(tmp), "%s/.tarit-upload-%ld", dir, (long)getpid());
        if (n < 0 || (size_t)n >= sizeof(tmp)) {
            send_session_error(fd, ENAMETOOLONG, "write");
            return;
        }
        (void)unlink(tmp);
        out = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    } else {
        out = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
    }
    if (out < 0) {
        send_session_error(fd, errno, "open for writing");
        return;
    }

    uint64_t total = 0;
    int failure = 0;
    bool complete = false;
    while (!complete) {
        uint8_t type = 0;
        uint32_t len = 0;
        unsigned char *payload = NULL;
        if (read_session_frame(fd, &type, &payload, &len) != 0) {
            /* The host went away mid-transfer: keep nothing. */
            close(out);
            if (replace) {
                (void)unlink(tmp);
            }
            return;
        }
        if (type == SESSION_FRAME_DATA) {
            if (failure == 0 && len > 0 && write_all(out, payload, len) < 0) {
                failure = errno;
            }
            total += len;
        } else if (type == SESSION_FRAME_END) {
            complete = true;
        }
        free(payload);
        if (failure != 0) {
            break;
        }
    }
    if (failure == 0 && replace) {
        mode_t mode = req->has_mode ? (mode_t)(req->mode & 07777U)
                                    : (existed ? (before.st_mode & 07777U) : 0644);
        uid_t uid = req->has_uid ? (uid_t)req->uid : (existed ? before.st_uid : (uid_t)-1);
        gid_t gid = req->has_gid ? (gid_t)req->gid : (existed ? before.st_gid : (gid_t)-1);
        if (fchown(out, uid, gid) < 0 || fchmod(out, mode) < 0) {
            failure = errno;
        }
    } else if (failure == 0 && req->has_mode && fchmod(out, (mode_t)(req->mode & 07777U)) < 0) {
        failure = errno;
    }
    if (close(out) < 0 && failure == 0) {
        failure = errno;
    }
    if (failure == 0 && replace && rename(tmp, path) < 0) {
        failure = errno;
    }
    if (failure != 0) {
        if (replace) {
            (void)unlink(tmp);
        }
        send_session_error(fd, failure, "write");
        return;
    }
    send_session_ok(fd, total);
}

static void session_read_file(int fd, const struct session_request *req) {
    if (req->path == NULL) {
        send_session_error(fd, EINVAL, "read");
        return;
    }
    int in = open(req->path, O_RDONLY | O_CLOEXEC);
    if (in < 0) {
        send_session_error(fd, errno, "open");
        return;
    }
    struct stat st;
    if (fstat(in, &st) < 0) {
        send_session_error(fd, errno, "stat");
        close(in);
        return;
    }
    /* A device or FIFO may never reach end of file. */
    if (!S_ISREG(st.st_mode)) {
        send_session_error(fd, S_ISDIR(st.st_mode) ? EISDIR : EINVAL, "read");
        close(in);
        return;
    }
    if (req->offset > 0 && lseek(in, (off_t)req->offset, SEEK_SET) < 0) {
        send_session_error(fd, errno, "seek");
        close(in);
        return;
    }
    char *buf = (char *)malloc(SESSION_CHUNK_BYTES);
    if (buf == NULL) {
        send_session_error(fd, ENOMEM, "read");
        close(in);
        return;
    }
    uint64_t total = 0;
    for (;;) {
        size_t want = SESSION_CHUNK_BYTES;
        if (req->length > 0) {
            if (total >= req->length) {
                break;
            }
            if (req->length - total < want) {
                want = (size_t)(req->length - total);
            }
        }
        ssize_t n = read(in, buf, want);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            send_session_error(fd, errno, "read");
            free(buf);
            close(in);
            return;
        }
        if (n == 0) {
            break;
        }
        if (send_session_frame(fd, SESSION_FRAME_OUT, buf, (uint32_t)n) < 0) {
            free(buf);
            close(in);
            return;
        }
        total += (uint64_t)n;
    }
    free(buf);
    close(in);
    send_session_ok(fd, total);
}

/* Append one directory entry record: kind, mode, uid, gid, size, mtime and
 * a length-prefixed name. Returns the bytes written. `out` holds at least
 * 31 + name_len bytes. */
static size_t encode_dir_entry(unsigned char *out, const struct stat *st, const char *name,
                               size_t name_len) {
    out[0] = S_ISREG(st->st_mode) ? 'f' : S_ISDIR(st->st_mode) ? 'd' : S_ISLNK(st->st_mode) ? 'l' : 'o';
    uint32_t mode = (uint32_t)(st->st_mode & 07777U);
    uint32_t uid = (uint32_t)st->st_uid;
    uint32_t gid = (uint32_t)st->st_gid;
    for (int i = 0; i < 4; i++) {
        out[1 + i] = (unsigned char)((mode >> (24 - 8 * i)) & 0xffU);
        out[5 + i] = (unsigned char)((uid >> (24 - 8 * i)) & 0xffU);
        out[9 + i] = (unsigned char)((gid >> (24 - 8 * i)) & 0xffU);
    }
    write_be64(out + 13, (uint64_t)st->st_size);
    write_be64(out + 21, (uint64_t)(int64_t)st->st_mtime);
    out[29] = (unsigned char)((name_len >> 8) & 0xffU);
    out[30] = (unsigned char)(name_len & 0xffU);
    if (name_len > 0) {
        memcpy(out + 31, name, name_len);
    }
    return 31U + name_len;
}

static void session_list_dir(int fd, const struct session_request *req) {
    if (req->path == NULL) {
        send_session_error(fd, EINVAL, "list");
        return;
    }
    DIR *dir = opendir(req->path);
    if (dir == NULL) {
        send_session_error(fd, errno, "open directory");
        return;
    }
    unsigned char *buf = (unsigned char *)malloc(SESSION_CHUNK_BYTES);
    if (buf == NULL) {
        send_session_error(fd, ENOMEM, "list");
        closedir(dir);
        return;
    }
    size_t used = 0;
    uint64_t count = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        struct stat st;
        if (fstatat(dirfd(dir), entry->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
            continue; /* removed while listing */
        }
        size_t name_len = strlen(entry->d_name);
        if (used + 31U + name_len > SESSION_CHUNK_BYTES) {
            if (send_session_frame(fd, SESSION_FRAME_OUT, buf, (uint32_t)used) < 0) {
                free(buf);
                closedir(dir);
                return;
            }
            used = 0;
        }
        used += encode_dir_entry(buf + used, &st, entry->d_name, name_len);
        count++;
    }
    closedir(dir);
    if (used > 0 && send_session_frame(fd, SESSION_FRAME_OUT, buf, (uint32_t)used) < 0) {
        free(buf);
        return;
    }
    free(buf);
    send_session_ok(fd, count);
}

static void session_stat(int fd, const struct session_request *req) {
    struct stat st;
    if (req->path == NULL || lstat(req->path, &st) < 0) {
        send_session_error(fd, req->path == NULL ? EINVAL : errno, "stat");
        return;
    }
    unsigned char record[31];
    size_t len = encode_dir_entry(record, &st, "", 0);
    if (send_session_frame(fd, SESSION_FRAME_OUT, record, (uint32_t)len) == 0) {
        send_session_ok(fd, 1);
    }
}

static int remove_tree_entry(const char *path, const struct stat *st, int type, struct FTW *ftw) {
    (void)st;
    (void)type;
    (void)ftw;
    return remove(path);
}

static bool path_is_root(const char *path) {
    while (*path == '/') {
        path++;
    }
    return *path == '\0';
}

static void session_remove(int fd, const struct session_request *req) {
    struct stat st;
    if (req->path == NULL || req->path[0] == '\0' || path_is_root(req->path)) {
        send_session_error(fd, EINVAL, "remove");
        return;
    }
    if (lstat(req->path, &st) < 0) {
        send_session_error(fd, errno, "remove");
        return;
    }
    int rc;
    if (!S_ISDIR(st.st_mode)) {
        rc = unlink(req->path);
    } else if ((req->flags & SESSION_FLAG_RECURSIVE) != 0) {
        /* Depth first, without following links or crossing into another
         * filesystem mounted below the directory. */
        rc = nftw(req->path, remove_tree_entry, 32, FTW_DEPTH | FTW_PHYS | FTW_MOUNT);
    } else {
        rc = rmdir(req->path);
    }
    if (rc != 0) {
        send_session_error(fd, errno, "remove");
        return;
    }
    send_session_ok(fd, 0);
}

/* ---- Tracked background commands ------------------------------------------
 *
 * A tracked command is a background command the host can come back to. Its
 * exit status and output are kept in a record directory, so any later
 * session can read them, including after a hibernation and wake or in a fork
 * of the VM. A monitor process owns each record: it runs the command, copies
 * its output into the record and writes the exit status once it ends.
 *
 * Records live in /run, a tmpfs when the agent is PID 1, so a reboot clears
 * them together with the processes they describe. Each output stream keeps
 * its newest EXEC_OUTPUT_KEEP bytes. Older bytes are punched out of the file,
 * which frees their memory but keeps every byte at the same offset, so a
 * reader's offsets stay valid. A record directory holds:
 *
 *   meta    "<pid> <monitor pid> <started, unix ms>", written once running
 *   cmd     'c' + the command line, or 'a' + NUL-separated arguments
 *   stdout, stderr
 *   status  "<exit code> <ended, unix ms>", written when the command ended */

#define EXEC_RECORDS_DIR "/run/tarit/exec"
#define EXEC_ID_MAX 64U
#define EXEC_OUTPUT_KEEP (1024U * 1024U)
#define EXEC_READ_MAX (4U * 1024U * 1024U)
#define EXEC_RECORDS_KEEP_FINISHED 64U
#define EXEC_RECORDS_MAX 256U
#define EXEC_WAIT_POLL_MS 20
#define EXEC_WAIT_MAX_MS 300000U
#define EXEC_REMOVE_WAIT_MS 3000U
#define EXEC_TEXT_MAX 4096U

enum exec_state { EXEC_RUNNING = 0, EXEC_EXITED = 1, EXEC_LOST = 2 };

/* A variable so the session tests can point it at a scratch directory. */
static const char *exec_records_dir = EXEC_RECORDS_DIR;

struct exec_record {
    char id[EXEC_ID_MAX + 1U];
    uint32_t pid;
    uint32_t monitor;
    enum exec_state state;
    int32_t exit_code;
    uint64_t started_ms;
    uint64_t ended_ms;
    uint64_t out_start;
    uint64_t out_end;
    uint64_t err_start;
    uint64_t err_end;
};

/* Ids come from the host and name a directory, so they are plain words. */
static bool exec_id_valid(const char *id) {
    size_t len = id == NULL ? 0U : strlen(id);
    if (len == 0U || len > EXEC_ID_MAX) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        char c = id[i];
        bool word = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    c == '-' || c == '_';
        if (!word) {
            return false;
        }
    }
    return true;
}

static int exec_record_path(char out[PATH_MAX], const char *id, const char *name) {
    int n = name == NULL ? snprintf(out, PATH_MAX, "%s/%s", exec_records_dir, id)
                         : snprintf(out, PATH_MAX, "%s/%s/%s", exec_records_dir, id, name);
    if (n < 0 || n >= PATH_MAX) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return 0;
}

/* The record's lock orders a signal against the monitor reaping the
 * command. The monitor holds it from writing the status until the child is
 * reaped; a handler holds it while it reads the state and signals. So a
 * handler that sees the command running signals a process group whose
 * leader is not yet reaped, whose id cannot have been reused. Returns the
 * descriptor to close to unlock, or -1. */
static int lock_exec_record(const char *id) {
    char path[PATH_MAX];
    if (exec_record_path(path, id, NULL) < 0) {
        return -1;
    }
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    while (flock(fd, LOCK_EX) < 0) {
        if (errno != EINTR) {
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
    }
    return fd;
}

static uint64_t realtime_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) < 0) {
        return 0;
    }
    return (uint64_t)now.tv_sec * 1000U + (uint64_t)now.tv_nsec / 1000000U;
}

/* Replace a small record file whole, so a reader sees all of it or none. */
static int write_record_file(const char *id, const char *name, const void *data, size_t len) {
    char path[PATH_MAX];
    char tmp[PATH_MAX];
    if (exec_record_path(path, id, name) < 0) {
        return -1;
    }
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        return -1;
    }
    int rc = write_all(fd, data, len);
    int error = errno;
    close(fd);
    if (rc == 0 && rename(tmp, path) == 0) {
        return 0;
    }
    if (rc == 0) {
        error = errno;
    }
    (void)unlink(tmp);
    errno = error;
    return -1;
}

/* Read up to cap - 1 bytes of a record file and terminate them. Returns the
 * length, or -1. */
static ssize_t read_record_file(const char *id, const char *name, char *out, size_t cap) {
    char path[PATH_MAX];
    if (exec_record_path(path, id, name) < 0) {
        return -1;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    size_t len = 0;
    while (len + 1U < cap) {
        ssize_t n = read(fd, out + len, cap - 1U - len);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            break;
        }
        len += (size_t)n;
    }
    close(fd);
    out[len] = '\0';
    return (ssize_t)len;
}

/* Where a stream's kept bytes start and where it ends. */
static void exec_stream_extent(const char *id, const char *name, uint64_t *start, uint64_t *end) {
    *start = 0;
    *end = 0;
    char path[PATH_MAX];
    if (exec_record_path(path, id, name) < 0) {
        return;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return;
    }
    struct stat st;
    if (fstat(fd, &st) == 0) {
        *end = (uint64_t)st.st_size;
        off_t data = lseek(fd, 0, SEEK_DATA);
        if (data >= 0) {
            *start = (uint64_t)data < *end ? (uint64_t)data : *end;
        } else if (errno == ENXIO) {
            /* Everything there is has been punched out. */
            *start = *end;
        }
    }
    close(fd);
}

static bool exec_status(const char *id, struct exec_record *rec) {
    char text[128];
    int code = 0;
    unsigned long long ended = 0;
    if (read_record_file(id, "status", text, sizeof(text)) < 0 ||
        sscanf(text, "%d %llu", &code, &ended) != 2) {
        return false;
    }
    rec->state = EXEC_EXITED;
    rec->exit_code = code;
    rec->ended_ms = ended;
    return true;
}

/* Load a record. Fails with ENOENT when there is none, or while it is still
 * being created. */
static int load_exec_record(const char *id, struct exec_record *rec) {
    memset(rec, 0, sizeof(*rec));
    char text[128];
    unsigned long pid = 0;
    unsigned long monitor = 0;
    unsigned long long started = 0;
    if (!exec_id_valid(id) || read_record_file(id, "meta", text, sizeof(text)) < 0 ||
        sscanf(text, "%lu %lu %llu", &pid, &monitor, &started) != 3 || pid == 0 ||
        monitor == 0 || pid > INT32_MAX || monitor > INT32_MAX) {
        errno = ENOENT;
        return -1;
    }
    snprintf(rec->id, sizeof(rec->id), "%s", id);
    rec->pid = (uint32_t)pid;
    rec->monitor = (uint32_t)monitor;
    rec->started_ms = started;
    if (!exec_status(id, rec)) {
        if (kill((pid_t)monitor, 0) == 0 || errno == EPERM) {
            rec->state = EXEC_RUNNING;
        } else if (!exec_status(id, rec)) {
            /* The monitor wrote the status and exited after the first look,
             * or it died without writing one (killed by the OOM killer). */
            rec->state = EXEC_LOST;
        }
    }
    exec_stream_extent(id, "stdout", &rec->out_start, &rec->out_end);
    exec_stream_extent(id, "stderr", &rec->err_start, &rec->err_end);
    return 0;
}

static size_t put_record_field(unsigned char *out, size_t at, uint8_t tag, const void *value,
                               uint32_t len) {
    out[at] = tag;
    out[at + 1U] = (unsigned char)((len >> 24) & 0xffU);
    out[at + 2U] = (unsigned char)((len >> 16) & 0xffU);
    out[at + 3U] = (unsigned char)((len >> 8) & 0xffU);
    out[at + 4U] = (unsigned char)(len & 0xffU);
    if (len > 0U) {
        memcpy(out + at + 5U, value, len);
    }
    return at + 5U + len;
}

static size_t put_record_u32(unsigned char *out, size_t at, uint8_t tag, uint32_t value) {
    unsigned char raw[4] = { (unsigned char)(value >> 24), (unsigned char)(value >> 16),
                             (unsigned char)(value >> 8), (unsigned char)value };
    return put_record_field(out, at, tag, raw, sizeof(raw));
}

static size_t put_record_u64(unsigned char *out, size_t at, uint8_t tag, uint64_t value) {
    unsigned char raw[8];
    write_be64(raw, value);
    return put_record_field(out, at, tag, raw, sizeof(raw));
}

/* Send a record as one RECORD frame of [tag][u32 BE length][value] fields.
 * The command is cut to EXEC_TEXT_MAX bytes: a listing describes it, the
 * caller already has it whole. */
static int send_exec_record(int fd, const struct exec_record *rec) {
    char cmd[EXEC_TEXT_MAX + 2U];
    ssize_t cmd_len = read_record_file(rec->id, "cmd", cmd, sizeof(cmd));
    unsigned char out[EXEC_TEXT_MAX * 2U + 512U];
    size_t at = 0;
    at = put_record_field(out, at, SESSION_RECORD_ID, rec->id, (uint32_t)strlen(rec->id));
    at = put_record_u32(out, at, SESSION_RECORD_PID, rec->pid);
    at = put_record_u32(out, at, SESSION_RECORD_STATE, (uint32_t)rec->state);
    if (rec->state == EXEC_EXITED) {
        at = put_record_u32(out, at, SESSION_RECORD_EXIT_CODE, (uint32_t)rec->exit_code);
        at = put_record_u64(out, at, SESSION_RECORD_ENDED_MS, rec->ended_ms);
    }
    at = put_record_u64(out, at, SESSION_RECORD_STARTED_MS, rec->started_ms);
    at = put_record_u64(out, at, SESSION_RECORD_STDOUT_START, rec->out_start);
    at = put_record_u64(out, at, SESSION_RECORD_STDOUT_END, rec->out_end);
    at = put_record_u64(out, at, SESSION_RECORD_STDERR_START, rec->err_start);
    at = put_record_u64(out, at, SESSION_RECORD_STDERR_END, rec->err_end);
    if (cmd_len > 1 && cmd[0] == 'c') {
        at = put_record_field(out, at, SESSION_RECORD_COMMAND, cmd + 1, (uint32_t)(cmd_len - 1));
    } else if (cmd_len > 1 && cmd[0] == 'a') {
        /* Arguments up to the cut; a cut one is dropped, not shortened. */
        const char *arg = cmd + 1;
        const char *end = cmd + cmd_len;
        while (arg < end) {
            const char *nul = memchr(arg, '\0', (size_t)(end - arg));
            if (nul == NULL || at + 5U + (size_t)(nul - arg) > sizeof(out)) {
                break;
            }
            at = put_record_field(out, at, SESSION_RECORD_ARG, arg, (uint32_t)(nul - arg));
            arg = nul + 1;
        }
    }
    return send_session_frame(fd, SESSION_FRAME_RECORD, out, (uint32_t)at);
}

static int remove_exec_record_dir(const char *id) {
    char dir[PATH_MAX];
    if (exec_record_path(dir, id, NULL) < 0) {
        return -1;
    }
    return nftw(dir, remove_tree_entry, 16, FTW_DEPTH | FTW_PHYS | FTW_MOUNT);
}

struct finished_exec {
    char id[EXEC_ID_MAX + 1U];
    uint64_t ended_ms;
};

static int compare_finished(const void *a, const void *b) {
    uint64_t x = ((const struct finished_exec *)a)->ended_ms;
    uint64_t y = ((const struct finished_exec *)b)->ended_ms;
    return x < y ? -1 : (x > y ? 1 : 0);
}

/* Remove all but the newest EXEC_RECORDS_KEEP_FINISHED finished records.
 * Returns how many records remain, or -1. */
static long prune_exec_records(void) {
    DIR *dir = opendir(exec_records_dir);
    if (dir == NULL) {
        return -1;
    }
    struct finished_exec *finished = NULL;
    size_t finished_count = 0;
    size_t finished_cap = 0;
    long total = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (!exec_id_valid(entry->d_name)) {
            continue;
        }
        total++;
        struct exec_record rec;
        if (load_exec_record(entry->d_name, &rec) < 0 || rec.state == EXEC_RUNNING) {
            continue;
        }
        if (finished_count == finished_cap) {
            size_t cap = finished_cap == 0 ? 64U : finished_cap * 2U;
            struct finished_exec *grown =
                (struct finished_exec *)realloc(finished, cap * sizeof(*finished));
            if (grown == NULL) {
                break;
            }
            finished = grown;
            finished_cap = cap;
        }
        snprintf(finished[finished_count].id, sizeof(finished[finished_count].id), "%s", rec.id);
        finished[finished_count].ended_ms = rec.ended_ms;
        finished_count++;
    }
    closedir(dir);
    if (finished_count > EXEC_RECORDS_KEEP_FINISHED) {
        qsort(finished, finished_count, sizeof(*finished), compare_finished);
        for (size_t i = 0; i < finished_count - EXEC_RECORDS_KEEP_FINISHED; i++) {
            if (remove_exec_record_dir(finished[i].id) == 0) {
                total--;
            }
        }
    }
    free(finished);
    return total;
}

/* Append output to a stream file and punch out what is older than the bytes
 * it keeps. A stream whose filesystem cannot punch holes keeps everything. */
static void keep_exec_output(int fd, const char *buf, size_t len, uint64_t *punched) {
    (void)write_all(fd, buf, len);
    off_t end = lseek(fd, 0, SEEK_CUR);
    if (end < 0 || (uint64_t)end <= EXEC_OUTPUT_KEEP + SESSION_CHUNK_BYTES) {
        return;
    }
    uint64_t to = ((uint64_t)end - EXEC_OUTPUT_KEEP) & ~(uint64_t)4095U;
    if (to > *punched &&
        fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, (off_t)*punched,
                  (off_t)(to - *punched)) == 0) {
        *punched = to;
    }
}

/* Runs in the monitor process, which the session handler forked and which
 * outlives it. Reports {-1, pid} once the command runs, or {stage, errno},
 * on report_fd. Never returns. */
static void exec_monitor(int report_fd, const struct session_request *req, const char *id) {
    (void)setsid();
    int files[2] = { -1, -1 };
    int pipes[2][2] = { { -1, -1 }, { -1, -1 } };
    int status_pipe[2] = { -1, -1 };
    int log_fd = -1;
    int report[2] = { 0, 0 };
    static const char *const names[2] = { "stdout", "stderr" };
    char path[PATH_MAX];
    for (size_t i = 0; i < 2U; i++) {
        if (exec_record_path(path, id, names[i]) < 0 ||
            (files[i] = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600)) < 0 ||
            open_command_pipe(pipes[i]) < 0) {
            report[1] = errno;
            goto failed;
        }
    }
    if (req->path != NULL && req->path[0] != '\0') {
        log_fd = open(req->path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        if (log_fd < 0) {
            report[0] = 3;
            report[1] = errno;
            goto failed;
        }
    }
    if (open_command_pipe(status_pipe) < 0) {
        report[1] = errno;
        goto failed;
    }
    pid_t pid = fork();
    if (pid < 0) {
        report[1] = errno;
        goto failed;
    }
    if (pid == 0) {
        session_exec_child(req, false, false, -1, pipes[0][1], pipes[1][1], status_pipe[1]);
    }
    close_if_open(&status_pipe[1]);
    close_if_open(&pipes[0][1]);
    close_if_open(&pipes[1][1]);
    if (read_exact_fd(status_pipe[0], report, sizeof(report)) == 0) {
        (void)wait_for_child(pid);
        goto failed;
    }
    close_if_open(&status_pipe[0]);

    char meta[96];
    int meta_len = snprintf(meta, sizeof(meta), "%ld %ld %llu\n", (long)pid, (long)getpid(),
                            (unsigned long long)realtime_ms());
    if (meta_len < 0 || write_record_file(id, "meta", meta, (size_t)meta_len) < 0) {
        report[0] = 0;
        report[1] = errno;
        (void)kill(-pid, SIGKILL);
        (void)wait_for_child(pid);
        goto failed;
    }
    report[0] = -1;
    report[1] = (int)pid;
    (void)write_all(report_fd, report, sizeof(report));
    close(report_fd);

    int fds[2] = { pipes[0][0], pipes[1][0] };
    uint64_t punched[2] = { 0, 0 };
    int pidfd = (int)syscall(SYS_pidfd_open, pid, 0);
    char *buf = (char *)malloc(SESSION_CHUNK_BYTES);
    if (buf == NULL) {
        /* Nowhere to copy output to: let the command write into closed
         * pipes rather than spin on them. Its exit is still recorded. */
        close_if_open(&fds[0]);
        close_if_open(&fds[1]);
    }
    bool exited = false;
    int exit_code = 0;
    uint64_t exited_at_ms = 0;
    for (;;) {
        if (!exited) {
            /* Look without reaping: until the status is written, the
             * command's pid, and so its process group id, stay taken, so a
             * signal sent to the group cannot reach an unrelated process. */
            siginfo_t info;
            memset(&info, 0, sizeof(info));
            int rc = waitid(P_PID, (id_t)pid, &info, WEXITED | WNOHANG | WNOWAIT);
            if (rc == 0 && info.si_pid == pid) {
                exited = true;
                exit_code = info.si_code == CLD_EXITED ? info.si_status : 128 + info.si_status;
            } else if (rc < 0 && errno != EINTR) {
                exited = true;
                exit_code = 127;
            }
            if (exited) {
                exited_at_ms = session_now_ms();
            }
        }
        if (exited && ((fds[0] < 0 && fds[1] < 0) ||
                       session_now_ms() - exited_at_ms >= SESSION_EXIT_DRAIN_MAX_MS)) {
            break;
        }
        struct pollfd pfds[3];
        pfds[0].fd = fds[0];
        pfds[0].events = POLLIN;
        pfds[1].fd = fds[1];
        pfds[1].events = POLLIN;
        pfds[2].fd = exited ? -1 : pidfd;
        pfds[2].events = POLLIN;
        for (size_t i = 0; i < 3U; i++) {
            pfds[i].revents = 0;
        }
        /* As for an attached command, stop collecting once output has been
         * quiet for a moment after the exit, so a process the command left
         * behind cannot hold the record open. */
        int timeout = exited ? SESSION_EXIT_DRAIN_MS : (pidfd >= 0 ? -1 : 20);
        int prc = poll(pfds, 3, timeout);
        if (prc < 0 && errno != EINTR) {
            break;
        }
        if (prc == 0 && exited) {
            break;
        }
        for (size_t i = 0; i < 2U && prc > 0 && buf != NULL; i++) {
            if (pfds[i].fd < 0 || (pfds[i].revents & (POLLIN | POLLHUP | POLLERR)) == 0) {
                continue;
            }
            ssize_t n = read(pfds[i].fd, buf, SESSION_CHUNK_BYTES);
            if (n < 0 && (errno == EINTR || errno == EAGAIN)) {
                continue;
            }
            if (n <= 0) {
                close_if_open(&fds[i]);
                continue;
            }
            keep_exec_output(files[i], buf, (size_t)n, &punched[i]);
            if (log_fd >= 0) {
                (void)write_all(log_fd, buf, (size_t)n);
            }
        }
    }
    if (!exited) {
        /* The loop failed: do not leave a command nobody can account for. */
        (void)kill(-pid, SIGKILL);
        exit_code = wait_for_child(pid);
    }
    /* Held until _exit: no handler signals between the status and the reap. */
    (void)lock_exec_record(id);
    char status[64];
    int status_len = snprintf(status, sizeof(status), "%d %llu\n", exit_code,
                              (unsigned long long)realtime_ms());
    if (status_len > 0) {
        (void)write_record_file(id, "status", status, (size_t)status_len);
    }
    (void)wait_for_child(pid);
    _exit(0);

failed:
    (void)write_all(report_fd, report, sizeof(report));
    _exit(0);
}

static void session_exec_start(int fd, const struct session_request *req) {
    if (!exec_id_valid(req->exec_id)) {
        send_session_error(fd, EINVAL, "exec id must be 1 to 64 letters, digits, '-' or '_'");
        return;
    }
    bool has_command = req->command != NULL && req->command[0] != '\0';
    if (has_command == (req->argc > 0)) {
        send_session_error(fd, 0, "exec needs exactly one of a command line and an argument vector");
        return;
    }
    if (make_directories(exec_records_dir, 0700) < 0) {
        send_session_error(fd, errno, "create the command records directory");
        return;
    }
    if (prune_exec_records() >= (long)EXEC_RECORDS_MAX) {
        send_session_error(fd, EAGAIN, "too many tracked commands; remove finished ones");
        return;
    }
    char dir[PATH_MAX];
    if (exec_record_path(dir, req->exec_id, NULL) < 0 || mkdir(dir, 0700) < 0) {
        send_session_error(fd, errno, "create the command record");
        return;
    }
    /* The command as given, for listings. */
    size_t cmd_len = 1U;
    if (has_command) {
        cmd_len += strlen(req->command);
    } else {
        for (size_t i = 0; i < req->argc; i++) {
            cmd_len += strlen(req->argv[i]) + 1U;
        }
    }
    char *cmd = (char *)malloc(cmd_len);
    int pipe_fds[2] = { -1, -1 };
    int report[2] = { 0, EIO };
    if (cmd == NULL) {
        report[1] = errno;
        goto failed;
    }
    cmd[0] = has_command ? 'c' : 'a';
    if (has_command) {
        memcpy(cmd + 1, req->command, cmd_len - 1U);
    } else {
        size_t at = 1U;
        for (size_t i = 0; i < req->argc; i++) {
            size_t len = strlen(req->argv[i]) + 1U;
            memcpy(cmd + at, req->argv[i], len);
            at += len;
        }
    }
    int rc = write_record_file(req->exec_id, "cmd", cmd, cmd_len);
    free(cmd);
    if (rc < 0 || open_command_pipe(pipe_fds) < 0) {
        report[1] = errno;
        goto failed;
    }
    pid_t monitor = fork();
    if (monitor < 0) {
        report[1] = errno;
        goto failed;
    }
    if (monitor == 0) {
        close(fd);
        close(pipe_fds[0]);
        exec_monitor(pipe_fds[1], req, req->exec_id);
    }
    close_if_open(&pipe_fds[1]);
    if (read_exact_fd(pipe_fds[0], report, sizeof(report)) != 0) {
        report[0] = 0;
        report[1] = EIO;
        goto failed;
    }
    close_if_open(&pipe_fds[0]);
    if (report[0] != -1) {
        goto failed;
    }
    send_session_u32(fd, SESSION_FRAME_STARTED, (uint32_t)report[1]);
    send_session_ok(fd, 0);
    return;

failed:
    close_if_open(&pipe_fds[0]);
    close_if_open(&pipe_fds[1]);
    (void)remove_exec_record_dir(req->exec_id);
    {
        static const char *const stages[] = { "start command", "chdir", "set user", "open log" };
        const char *stage = (report[0] >= 0 && report[0] <= 3) ? stages[report[0]] : stages[0];
        send_session_error(fd, report[1], stage);
    }
}

/* Sleep for one poll interval. False once the host has closed the session,
 * so a wait never outlives the request that asked for it. */
static bool exec_wait_tick(int fd) {
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLRDHUP;
    pfd.revents = 0;
    int rc = poll(&pfd, 1, EXEC_WAIT_POLL_MS);
    return !(rc > 0 && (pfd.revents & (POLLRDHUP | POLLHUP | POLLERR)) != 0);
}

static uint64_t exec_wait_deadline(const struct session_request *req) {
    uint32_t wait = req->wait_ms < EXEC_WAIT_MAX_MS ? req->wait_ms : EXEC_WAIT_MAX_MS;
    return session_now_ms() + wait;
}

/* One record, waiting up to wait_ms for it to finish; or every record. */
static void session_exec_info(int fd, const struct session_request *req) {
    if (req->exec_id != NULL) {
        uint64_t deadline = exec_wait_deadline(req);
        struct exec_record rec;
        for (;;) {
            if (load_exec_record(req->exec_id, &rec) < 0) {
                send_session_error(fd, ENOENT, "no such command");
                return;
            }
            if (rec.state != EXEC_RUNNING || session_now_ms() >= deadline || !exec_wait_tick(fd)) {
                break;
            }
        }
        if (send_exec_record(fd, &rec) == 0) {
            send_session_ok(fd, 1);
        }
        return;
    }
    DIR *dir = opendir(exec_records_dir);
    if (dir == NULL) {
        if (errno == ENOENT) {
            send_session_ok(fd, 0);
        } else {
            send_session_error(fd, errno, "list commands");
        }
        return;
    }
    uint64_t count = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        struct exec_record rec;
        if (load_exec_record(entry->d_name, &rec) < 0) {
            continue;
        }
        if (send_exec_record(fd, &rec) < 0) {
            closedir(dir);
            return;
        }
        count++;
    }
    closedir(dir);
    send_session_ok(fd, count);
}

static int send_exec_stream(int fd, const struct exec_record *rec, const char *name,
                            uint8_t frame, uint64_t from, uint64_t start, uint64_t end,
                            uint64_t limit) {
    if (from < start) {
        from = start;
    }
    if (from >= end) {
        return 0;
    }
    uint64_t to = end - from > limit ? from + limit : end;
    char path[PATH_MAX];
    if (exec_record_path(path, rec->id, name) < 0) {
        return -1;
    }
    int file = open(path, O_RDONLY | O_CLOEXEC);
    if (file < 0) {
        return -1;
    }
    char *buf = (char *)malloc(SESSION_CHUNK_BYTES);
    int rc = buf == NULL ? -1 : 0;
    while (rc == 0 && from < to) {
        size_t want = to - from < SESSION_CHUNK_BYTES ? (size_t)(to - from) : SESSION_CHUNK_BYTES;
        ssize_t n = pread(file, buf, want, (off_t)from);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            /* The record is gone or shrank under us: what was sent stands. */
            break;
        }
        rc = send_session_frame(fd, frame, buf, (uint32_t)n);
        from += (uint64_t)n;
    }
    free(buf);
    close(file);
    return rc;
}

/* The record, then each stream's bytes from the requested offsets, at most
 * `length` of each. Waits up to wait_ms for something new: output past the
 * offsets, or the end of the command. The record is taken before the bytes
 * are read, so when it says the command has ended, the bytes are final. */
static void session_exec_read(int fd, const struct session_request *req) {
    uint64_t limit = req->length == 0 || req->length > EXEC_READ_MAX ? EXEC_READ_MAX : req->length;
    uint64_t deadline = exec_wait_deadline(req);
    struct exec_record rec;
    for (;;) {
        if (load_exec_record(req->exec_id, &rec) < 0) {
            send_session_error(fd, ENOENT, "no such command");
            return;
        }
        bool news = rec.state != EXEC_RUNNING || rec.out_end > req->offset ||
                    rec.err_end > req->err_offset;
        if (news || session_now_ms() >= deadline || !exec_wait_tick(fd)) {
            break;
        }
    }
    if (send_exec_record(fd, &rec) < 0 ||
        send_exec_stream(fd, &rec, "stdout", SESSION_FRAME_OUT, req->offset, rec.out_start,
                         rec.out_end, limit) < 0 ||
        send_exec_stream(fd, &rec, "stderr", SESSION_FRAME_ERR, req->err_offset, rec.err_start,
                         rec.err_end, limit) < 0) {
        return;
    }
    send_session_ok(fd, 0);
}

static void session_exec_signal(int fd, const struct session_request *req) {
    int signo = req->has_signal ? (int)req->signal : SIGKILL;
    if (signo < 1 || signo > 64) {
        send_session_error(fd, EINVAL, "signal");
        return;
    }
    int lock = lock_exec_record(req->exec_id);
    struct exec_record rec;
    if (lock < 0 || load_exec_record(req->exec_id, &rec) < 0) {
        close_if_open(&lock);
        send_session_error(fd, ENOENT, "no such command");
        return;
    }
    bool running = rec.state == EXEC_RUNNING;
    int err = running && kill(-(pid_t)rec.pid, signo) < 0 ? errno : 0;
    close_if_open(&lock);
    if (!running) {
        send_session_error(fd, ESRCH, "the command has already ended");
    } else if (err != 0) {
        send_session_error(fd, err, "signal the command");
    } else {
        send_session_ok(fd, 0);
    }
}

/* Kill a running command's process group, wait briefly for its monitor to
 * finish the record, and remove the record. */
static void session_exec_remove(int fd, const struct session_request *req) {
    int lock = lock_exec_record(req->exec_id);
    struct exec_record rec;
    if (lock < 0 || load_exec_record(req->exec_id, &rec) < 0) {
        close_if_open(&lock);
        send_session_error(fd, ENOENT, "no such command");
        return;
    }
    if (rec.state == EXEC_RUNNING) {
        (void)kill(-(pid_t)rec.pid, SIGKILL);
    }
    /* The monitor needs the lock to finish the record. */
    close_if_open(&lock);
    if (rec.state == EXEC_RUNNING) {
        uint64_t deadline = session_now_ms() + EXEC_REMOVE_WAIT_MS;
        while (load_exec_record(req->exec_id, &rec) == 0 && rec.state == EXEC_RUNNING &&
               session_now_ms() < deadline && exec_wait_tick(fd)) {
        }
    }
    if (remove_exec_record_dir(req->exec_id) < 0) {
        send_session_error(fd, errno, "remove the command record");
        return;
    }
    send_session_ok(fd, 0);
}

static void handle_session_client(int fd) {
    uint8_t type = 0;
    uint32_t len = 0;
    unsigned char *payload = NULL;
    if (read_session_frame(fd, &type, &payload, &len) != 0) {
        return;
    }
    struct session_request req;
    if (type != SESSION_FRAME_OPEN) {
        free(payload);
        send_session_error(fd, 0, "expected OPEN frame");
        return;
    }
    if (parse_session_open(payload, len, &req) < 0) {
        int error = errno;
        free(payload);
        send_session_error(fd, error, "bad session request");
        return;
    }
    free(payload);
    switch (req.op) {
    case SESSION_OP_EXEC:
        session_exec(fd, &req);
        break;
    case SESSION_OP_WRITE_FILE:
        session_write_file(fd, &req);
        break;
    case SESSION_OP_READ_FILE:
        session_read_file(fd, &req);
        break;
    case SESSION_OP_LIST_DIR:
        session_list_dir(fd, &req);
        break;
    case SESSION_OP_STAT:
        session_stat(fd, &req);
        break;
    case SESSION_OP_MKDIR:
        if (req.path == NULL || req.path[0] == '\0') {
            send_session_error(fd, EINVAL, "mkdir");
        } else {
            mode_t mode = req.has_mode ? (mode_t)(req.mode & 07777U) : 0755;
            int rc = (req.flags & SESSION_FLAG_PARENTS) != 0 ? make_directories(req.path, mode)
                                                            : mkdir(req.path, mode);
            if (rc < 0) {
                send_session_error(fd, errno, "mkdir");
            } else {
                send_session_ok(fd, 0);
            }
        }
        break;
    case SESSION_OP_REMOVE:
        session_remove(fd, &req);
        break;
    case SESSION_OP_RENAME:
        if (req.path == NULL || req.path2 == NULL) {
            send_session_error(fd, EINVAL, "rename");
        } else if (rename(req.path, req.path2) < 0) {
            send_session_error(fd, errno, "rename");
        } else {
            send_session_ok(fd, 0);
        }
        break;
    case SESSION_OP_EXEC_START:
        session_exec_start(fd, &req);
        break;
    case SESSION_OP_EXEC_INFO:
        session_exec_info(fd, &req);
        break;
    case SESSION_OP_EXEC_READ:
    case SESSION_OP_EXEC_SIGNAL:
    case SESSION_OP_EXEC_REMOVE:
        if (!exec_id_valid(req.exec_id)) {
            send_session_error(fd, EINVAL, "exec id");
        } else if (req.op == SESSION_OP_EXEC_READ) {
            session_exec_read(fd, &req);
        } else if (req.op == SESSION_OP_EXEC_SIGNAL) {
            session_exec_signal(fd, &req);
        } else {
            session_exec_remove(fd, &req);
        }
        break;
    default:
        send_session_error(fd, ENOSYS, "unknown session operation");
        break;
    }
}

static int listen_host_vsock(unsigned int port) {
    int fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = VMADDR_CID_ANY;
    addr.svm_port = port;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(fd, 64) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void serve_sessions_forever(void) {
    for (;;) {
        int listen_fd = listen_host_vsock(VMM_SESSION_VSOCK_PORT);
        if (listen_fd < 0) {
            sleep_us(VSOCK_RECONNECT_BACKOFF_MAX_US);
            continue;
        }
        for (;;) {
            reap_pty_clients();
            struct pollfd pfd;
            pfd.fd = listen_fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            int prc = poll(&pfd, 1, 1000);
            if (prc < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            if (prc == 0) {
                continue;
            }
            struct sockaddr_vm peer;
            socklen_t peer_len = sizeof(peer);
            memset(&peer, 0, sizeof(peer));
            int fd = accept4(listen_fd, (struct sockaddr *)&peer, &peer_len, SOCK_CLOEXEC);
            if (fd < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                    continue;
                }
                break;
            }
            /* Sessions run commands and write files as root. Only the host
             * may open one; a guest-local vsock client must not. */
            if (!pty_peer_is_host(&peer, peer_len)) {
                close(fd);
                continue;
            }
            pid_t pid = fork();
            if (pid == 0) {
                close(listen_fd);
                handle_session_client(fd);
                close(fd);
                _exit(0);
            }
            close(fd);
        }
        close(listen_fd);
        sleep_us(VSOCK_RECONNECT_BACKOFF_INITIAL_US);
    }
}

/* Serve exec over vsock forever: (re)connect to the host, announce readiness,
 * then run VMM_EXEC: commands until the connection drops, and reconnect. Runs in
 * a forked child so the serial loop remains an independent fallback. If there is
 * no virtio-vsock device (older kernel/host), connect just keeps failing and
 * this backs off to 1 Hz while serial handles exec. */
static void serve_vsock_forever(void) {
    char line[LINE_MAX_LEN];
    unsigned int reconnect_backoff_us = VSOCK_RECONNECT_BACKOFF_INITIAL_US;
    /* Resolve the post-fork hook path once now, so its dentry (usually a
     * negative one) is cached before any snapshot is taken. Each clone's
     * repair then resolves it from memory instead of reading the root disk;
     * the repair still opens the path for real, so a hook installed later
     * runs as before. */
    struct stat hook_st;
    (void)lstat(POST_FORK_HOOK_PATH, &hook_st);
    for (;;) {
        int fd = vsock_connect_host();
        if (fd < 0) {
            sleep_us(reconnect_backoff_us);
            if (reconnect_backoff_us < VSOCK_RECONNECT_BACKOFF_MAX_US / 2U) {
                reconnect_backoff_us *= 2U;
            } else {
                reconnect_backoff_us = VSOCK_RECONNECT_BACKOFF_MAX_US;
            }
            continue;
        }
        reconnect_backoff_us = VSOCK_RECONNECT_BACKOFF_INITIAL_US;
        (void)serial_write(fd, "VMM_AGENT_READY\n", 16);
        (void)serial_write(fd, EXEC_PROTOCOL_LINE, sizeof(EXEC_PROTOCOL_LINE) - 1U);
        for (;;) {
            unsigned char prefix[EXEC_FRAME_MAGIC_LEN];
            int rc = read_exact_fd(fd, prefix, sizeof(prefix));
            if (rc < 0) {
                break; /* peer closed (e.g. after restore) -> reconnect */
            }
            if (rc > 0) {
                break;
            }
            if (memcmp(prefix, EXEC_FRAME_MAGIC, EXEC_FRAME_MAGIC_LEN) == 0) {
                uint64_t request_id = 0;
                char *command = NULL;
                if (read_exec_request_frame(fd, prefix, &request_id, &command) < 0) {
                    break;
                }
                run_command_chunked(fd, request_id, command);
                free(command);
                continue;
            }
            rc = read_line_with_prefix(fd, prefix, sizeof(prefix), line, sizeof(line), true);
            if (rc < 0) {
                break;
            }
            if (rc > 0 || line[0] == '\0') {
                continue;
            }
            if (strncmp(line, EXEC_PREFIX, EXEC_PREFIX_LEN) == 0) {
                run_command(fd, line + EXEC_PREFIX_LEN);
            } else if (strncmp(line, PROBE_PREFIX, PROBE_PREFIX_LEN) == 0) {
                run_probe(fd, line + PROBE_PREFIX_LEN);
            } else if (strncmp(line, REPAIR_NET_PREFIX, REPAIR_NET_PREFIX_LEN) == 0) {
                run_guest_network_repair(fd, line + REPAIR_NET_PREFIX_LEN);
            }
        }
        close(fd);
    }
}
#endif

static void serve_serial_forever(void) {
    int serial_fd = open_serial();
    if (serial_fd < 0) {
        return;
    }

    /* Readiness banner: lets the host know the agent is up and listening
     * (the controller can wait for this before sending the first VMM_EXEC),
     * and doubles as a diagnostic that the agent started + serial output works. */
    (void)serial_write(serial_fd, "VMM_AGENT_READY\n", 16);

    char line[LINE_MAX_LEN];
    for (;;) {
        int rc = read_line(serial_fd, line, sizeof(line));
        if (rc < 0) {
            close(serial_fd);
            sleep(1);
            serial_fd = open_serial();
            if (serial_fd < 0) {
                sleep(1);
            }
            continue;
        }
        if (rc > 0 || line[0] == '\0') {
            continue;
        }
        if (strncmp(line, EXEC_PREFIX, EXEC_PREFIX_LEN) == 0) {
            run_command(serial_fd, line + EXEC_PREFIX_LEN);
        } else if (strncmp(line, PROBE_PREFIX, PROBE_PREFIX_LEN) == 0) {
            run_probe(serial_fd, line + PROBE_PREFIX_LEN);
        } else if (strncmp(line, REPAIR_NET_PREFIX, REPAIR_NET_PREFIX_LEN) == 0) {
            run_guest_network_repair(serial_fd, line + REPAIR_NET_PREFIX_LEN);
        }
    }
}

#ifdef __linux__
static uint64_t monotonic_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) < 0) {
        /* Continuing with a broken clock would remove the restart bound. */
        _exit(1);
    }
    return (uint64_t)now.tv_sec * 1000U + (uint64_t)now.tv_nsec / 1000000U;
}

static int supervise_workers(bool is_init) {
    struct agent_worker workers[] = {
        {.name = "vsock exec", .serve = serve_vsock_forever},
        {.name = "vsock PTY", .serve = serve_pty_forever},
        {.name = "vsock sessions", .serve = serve_sessions_forever},
        {.name = "serial", .serve = serve_serial_forever},
    };
    const size_t count = sizeof(workers) / sizeof(workers[0]);
    /* Sleep until a worker exits, an adopted orphan needs reaping, a restart
     * falls due or (not as PID 1) we are told to stop. Blocking these signals
     * first means none can arrive between the reap and the wait unseen. */
    sigset_t wait_set;
    sigset_t child_mask;
    worker_wait_signals(&wait_set, is_init);
    if (sigprocmask(SIG_BLOCK, &wait_set, &child_mask) < 0) {
        return 1;
    }
    for (;;) {
        uint64_t now = monotonic_ms();
        int status;
        pid_t pid;
        while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
            if (worker_reaped(workers, count, pid, now)) {
                fprintf(stderr, "vmm-agent: service worker %ld exited (status %d); restarting with backoff\n",
                        (long)pid, status);
            }
        }
        for (size_t i = 0; i < count; ++i) {
            if (worker_start(&workers[i], now, fork, &child_mask) < 0) {
                fprintf(stderr, "vmm-agent: fork %s: %s; retrying with backoff\n",
                        workers[i].name, strerror(errno));
            }
        }
        int64_t wait_ms = worker_next_wait_ms(workers, count, monotonic_ms());
        int sig;
        if (wait_ms < 0) {
            sig = sigwaitinfo(&wait_set, NULL);
        } else {
            struct timespec timeout;
            timeout.tv_sec = (time_t)(wait_ms / 1000);
            timeout.tv_nsec = (long)(wait_ms % 1000) * 1000000L;
            sig = sigtimedwait(&wait_set, NULL, &timeout);
        }
        if (sig == SIGTERM || sig == SIGINT) {
            break;
        }
    }
    /* Termination is bounded even if a worker is stuck serving a command.
     * PID 1 also keeps reaping adopted command/session orphans while running. */
    for (size_t i = 0; i < count; ++i) {
        if (workers[i].pid > 0) (void)kill(workers[i].pid, SIGTERM);
    }
    sleep_us(100000U);
    for (size_t i = 0; i < count; ++i) {
        if (workers[i].pid > 0) {
            (void)kill(workers[i].pid, SIGKILL);
            while (waitpid(workers[i].pid, NULL, 0) < 0 && errno == EINTR) {}
        }
    }
    return 0;
}
#endif

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    bool is_init = (getpid() == 1);
    if (is_init) {
        setup_as_init();
        configure_boot_dns();
    }
#ifdef __linux__
    return supervise_workers(is_init);
#else
    serve_serial_forever();
    return 1;
#endif
}
