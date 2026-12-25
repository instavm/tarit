/* Drives the agent session handler over a socket pair. The handler does not
 * care that its stream is not virtio-vsock, so this covers the protocol and
 * the process handling on any Linux host, without a VM. */
#define main agent_main
#include "vmm-agent.c"
#undef main
#include <assert.h>
#ifdef __linux__
#include <sched.h>
#endif

struct session {
    int fd;
    pid_t handler;
};

struct builder {
    unsigned char bytes[8192];
    size_t len;
};

static void open_begin(struct builder *b, uint8_t op) {
    b->bytes[0] = op;
    b->len = 1;
}

static void open_bytes(struct builder *b, uint8_t tag, const void *value, uint32_t len) {
    assert(b->len + 5U + len <= sizeof(b->bytes));
    b->bytes[b->len] = tag;
    b->bytes[b->len + 1] = (unsigned char)(len >> 24);
    b->bytes[b->len + 2] = (unsigned char)(len >> 16);
    b->bytes[b->len + 3] = (unsigned char)(len >> 8);
    b->bytes[b->len + 4] = (unsigned char)len;
    memcpy(b->bytes + b->len + 5, value, len);
    b->len += 5U + len;
}

static void open_text(struct builder *b, uint8_t tag, const char *value) {
    open_bytes(b, tag, value, (uint32_t)strlen(value));
}

static void open_u32(struct builder *b, uint8_t tag, uint32_t value) {
    unsigned char raw[4] = { (unsigned char)(value >> 24), (unsigned char)(value >> 16),
                             (unsigned char)(value >> 8), (unsigned char)value };
    open_bytes(b, tag, raw, 4);
}

static void open_u64(struct builder *b, uint8_t tag, uint64_t value) {
    unsigned char raw[8];
    write_be64(raw, value);
    open_bytes(b, tag, raw, 8);
}

static struct session start_session(const struct builder *b) {
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        close(sv[0]);
        handle_session_client(sv[1]);
        _exit(0);
    }
    close(sv[1]);
    assert(write_pty_frame(sv[0], SESSION_FRAME_OPEN, b->bytes, (uint32_t)b->len) == 0);
    struct session s = { sv[0], pid };
    return s;
}

static void end_session(struct session *s) {
    close(s->fd);
    int status;
    assert(waitpid(s->handler, &status, 0) == s->handler);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

struct reply {
    uint8_t type;
    uint32_t len;
    unsigned char *payload;
};

/* Returns false at end of stream. */
static bool next_frame(struct session *s, struct reply *r) {
    free(r->payload);
    r->payload = NULL;
    int rc = read_session_frame(s->fd, &r->type, &r->payload, &r->len);
    /* A handler that replies and exits without reading the rest of what the
     * host sent resets the stream; its reply was still delivered first. */
    assert(rc >= 0 || errno == ECONNRESET);
    return rc == 0;
}

struct outcome {
    char out[400000];
    size_t out_len;
    char err[4096];
    size_t err_len;
    bool started;
    uint32_t pid;
    bool exited;
    int exit_code;
    bool ok;
    uint64_t ok_value;
    bool failed;
    size_t records;
    unsigned char record[16384];
    uint32_t record_len;
    uint32_t error;
    char message[512];
};

static void collect(struct session *s, struct outcome *o) {
    struct reply r = { 0, 0, NULL };
    memset(o, 0, sizeof(*o));
    while (next_frame(s, &r)) {
        switch (r.type) {
        case SESSION_FRAME_STARTED:
            o->started = true;
            o->pid = read_be32(r.payload);
            break;
        case SESSION_FRAME_OUT:
            assert(o->out_len + r.len < sizeof(o->out));
            memcpy(o->out + o->out_len, r.payload, r.len);
            o->out_len += r.len;
            break;
        case SESSION_FRAME_ERR:
            assert(o->err_len + r.len < sizeof(o->err));
            memcpy(o->err + o->err_len, r.payload, r.len);
            o->err_len += r.len;
            break;
        case SESSION_FRAME_EXIT:
            o->exited = true;
            o->exit_code = (int)read_be32(r.payload);
            break;
        case SESSION_FRAME_OK:
            o->ok = true;
            o->ok_value = read_be64(r.payload);
            break;
        case SESSION_FRAME_RECORD:
            /* Keeps the last one; listings are checked by count. */
            assert(r.len <= sizeof(o->record));
            memcpy(o->record, r.payload, r.len);
            o->record_len = r.len;
            o->records++;
            break;
        case SESSION_FRAME_ERROR:
            o->failed = true;
            o->error = read_be32(r.payload);
            snprintf(o->message, sizeof(o->message), "%.*s", (int)(r.len - 4U), r.payload + 4);
            break;
        default:
            assert(!"unexpected frame");
        }
    }
    free(r.payload);
    o->out[o->out_len] = '\0';
    o->err[o->err_len] = '\0';
}

static struct outcome *run(const struct builder *b) {
    static struct outcome o;
    struct session s = start_session(b);
    collect(&s, &o);
    end_session(&s);
    return &o;
}

static uint64_t now_ms(void) {
    struct timespec ts;
    assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000U + (uint64_t)ts.tv_nsec / 1000000U;
}

static void test_exec_env_and_cwd(void) {
    struct builder b;
    open_begin(&b, SESSION_OP_EXEC);
    open_text(&b, SESSION_FIELD_COMMAND, "printf '%s:%s' \"$GREETING\" \"$PWD\"");
    open_text(&b, SESSION_FIELD_ENV, "GREETING=hello world");
    open_text(&b, SESSION_FIELD_CWD, "/tmp");
    struct outcome *o = run(&b);
    assert(o->started && o->pid > 0);
    assert(o->exited && o->exit_code == 0);
    assert(strcmp(o->out, "hello world:/tmp") == 0);
    assert(o->err_len == 0);
}

static void test_exec_argv_and_stdin(void) {
    struct builder b;
    open_begin(&b, SESSION_OP_EXEC);
    open_text(&b, SESSION_FIELD_ARG, "cat");
    open_text(&b, SESSION_FIELD_ARG, "-");
    open_u32(&b, SESSION_FIELD_FLAGS, SESSION_FLAG_STDIN);
    struct session s = start_session(&b);
    /* More than a pipe holds, so the handler must apply backpressure. */
    size_t total = 300000;
    char *input = malloc(total);
    assert(input != NULL);
    for (size_t i = 0; i < total; i++) {
        input[i] = (char)('a' + (i % 26));
    }
    pid_t writer = fork();
    assert(writer >= 0);
    if (writer == 0) {
        for (size_t at = 0; at < total; at += 50000) {
            assert(write_pty_frame(s.fd, SESSION_FRAME_DATA, input + at, 50000) == 0);
        }
        assert(write_pty_frame(s.fd, SESSION_FRAME_END, NULL, 0) == 0);
        _exit(0);
    }
    static struct outcome o;
    collect(&s, &o);
    assert(waitpid(writer, NULL, 0) == writer);
    end_session(&s);
    assert(o.exited && o.exit_code == 0);
    assert(o.out_len == total && memcmp(o.out, input, total) == 0);
    free(input);
}

static void test_exec_without_stdin_reads_end_of_file(void) {
    struct builder b;
    open_begin(&b, SESSION_OP_EXEC);
    open_text(&b, SESSION_FIELD_COMMAND, "cat; echo done");
    struct outcome *o = run(&b);
    assert(o->exited && o->exit_code == 0 && strcmp(o->out, "done\n") == 0);
}

static void test_exec_stderr_and_exit_code(void) {
    struct builder b;
    open_begin(&b, SESSION_OP_EXEC);
    open_text(&b, SESSION_FIELD_COMMAND, "echo oops >&2; exit 3");
    struct outcome *o = run(&b);
    assert(o->exited && o->exit_code == 3);
    assert(strcmp(o->err, "oops\n") == 0 && o->out_len == 0);
}

static void test_exec_missing_program_and_directory(void) {
    struct builder b;
    open_begin(&b, SESSION_OP_EXEC);
    open_text(&b, SESSION_FIELD_ARG, "/nonexistent/program");
    struct outcome *o = run(&b);
    assert(o->exited && o->exit_code == 127 && strstr(o->err, "/nonexistent/program") != NULL);

    open_begin(&b, SESSION_OP_EXEC);
    open_text(&b, SESSION_FIELD_COMMAND, "true");
    open_text(&b, SESSION_FIELD_CWD, "/nonexistent/dir");
    o = run(&b);
    assert(o->failed && o->error == (uint32_t)ENOENT && !o->started && !o->exited);
    assert(strstr(o->message, "chdir") != NULL);

    /* Neither a command line nor an argument vector, and both. */
    open_begin(&b, SESSION_OP_EXEC);
    o = run(&b);
    assert(o->failed && !o->started);
    open_begin(&b, SESSION_OP_EXEC);
    open_text(&b, SESSION_FIELD_COMMAND, "true");
    open_text(&b, SESSION_FIELD_ARG, "true");
    o = run(&b);
    assert(o->failed && !o->started);
}

static void test_exec_signal_reaches_the_process_group(void) {
    struct builder b;
    open_begin(&b, SESSION_OP_EXEC);
    open_text(&b, SESSION_FIELD_COMMAND, "sleep 30 & wait");
    struct session s = start_session(&b);
    struct reply r = { 0, 0, NULL };
    assert(next_frame(&s, &r) && r.type == SESSION_FRAME_STARTED);
    unsigned char signo = SIGTERM;
    uint64_t started = now_ms();
    assert(write_pty_frame(s.fd, SESSION_FRAME_SIGNAL, &signo, 1) == 0);
    assert(next_frame(&s, &r) && r.type == SESSION_FRAME_EXIT);
    assert((int)read_be32(r.payload) == 128 + SIGTERM);
    /* The background sleep died with the shell, so nothing held the pipes. */
    assert(now_ms() - started < 5000);
    free(r.payload);
    end_session(&s);
}

static void test_exec_hangup_kills_the_command(void) {
    struct builder b;
    open_begin(&b, SESSION_OP_EXEC);
    open_text(&b, SESSION_FIELD_ARG, "sleep");
    open_text(&b, SESSION_FIELD_ARG, "30");
    struct session s = start_session(&b);
    struct reply r = { 0, 0, NULL };
    assert(next_frame(&s, &r) && r.type == SESSION_FRAME_STARTED);
    pid_t command = (pid_t)read_be32(r.payload);
    free(r.payload);
    assert(kill(command, 0) == 0);
    end_session(&s);
    /* The handler reaped it before exiting. */
    assert(kill(command, 0) < 0 && errno == ESRCH);
}

static void test_exec_returns_when_a_background_process_keeps_the_pipes(void) {
    struct builder b;
    open_begin(&b, SESSION_OP_EXEC);
    open_text(&b, SESSION_FIELD_COMMAND, "sleep 20 & echo started");
    uint64_t started = now_ms();
    struct outcome *o = run(&b);
    assert(o->exited && o->exit_code == 0 && strcmp(o->out, "started\n") == 0);
    assert(now_ms() - started < 5000);
}

static void test_exec_large_output(void) {
    struct builder b;
    open_begin(&b, SESSION_OP_EXEC);
    open_text(&b, SESSION_FIELD_COMMAND, "head -c 300000 /dev/zero");
    struct outcome *o = run(&b);
    assert(o->exited && o->exit_code == 0 && o->out_len == 300000);
}

static void read_whole(const char *path, char *out, size_t cap) {
    int fd = open(path, O_RDONLY);
    assert(fd >= 0);
    ssize_t n = read(fd, out, cap - 1);
    assert(n >= 0);
    out[n] = '\0';
    close(fd);
}

static void test_exec_detached(const char *dir) {
    char log[PATH_MAX];
    snprintf(log, sizeof(log), "%s/detached.log", dir);
    struct builder b;
    open_begin(&b, SESSION_OP_EXEC);
    open_text(&b, SESSION_FIELD_COMMAND, "sleep 0.3; echo finished");
    open_u32(&b, SESSION_FIELD_FLAGS, SESSION_FLAG_DETACH);
    open_text(&b, SESSION_FIELD_PATH, log);
    uint64_t started = now_ms();
    struct outcome *o = run(&b);
    /* The session ends at once; the command keeps running. */
    assert(o->started && !o->exited && !o->failed);
    assert(now_ms() - started < 250);
    char text[64] = "";
    for (int i = 0; i < 100 && strcmp(text, "finished\n") != 0; i++) {
        sleep_us(50000);
        read_whole(log, text, sizeof(text));
    }
    assert(strcmp(text, "finished\n") == 0);
    assert(unlink(log) == 0);
}

/* The value of the first field with `tag` in the last record, or NULL. */
static const unsigned char *record_field(const struct outcome *o, uint8_t tag, uint32_t *len) {
    uint32_t at = 0;
    while (at + 5U <= o->record_len) {
        uint32_t field_len = read_be32(o->record + at + 1U);
        assert(at + 5U + field_len <= o->record_len);
        if (o->record[at] == tag) {
            *len = field_len;
            return o->record + at + 5U;
        }
        at += 5U + field_len;
    }
    return NULL;
}

static uint64_t record_u64(const struct outcome *o, uint8_t tag) {
    uint32_t len = 0;
    const unsigned char *value = record_field(o, tag, &len);
    assert(value != NULL);
    return len == 8U ? read_be64(value) : (uint64_t)read_be32(value);
}

static void tracked_begin(struct builder *b, uint8_t op, const char *id) {
    open_begin(b, op);
    open_text(b, SESSION_FIELD_EXEC_ID, id);
}

static struct outcome *tracked_start(const char *id, const char *command) {
    struct builder b;
    tracked_begin(&b, SESSION_OP_EXEC_START, id);
    open_text(&b, SESSION_FIELD_COMMAND, command);
    return run(&b);
}

static struct outcome *tracked_info(const char *id, uint32_t wait_ms) {
    struct builder b;
    tracked_begin(&b, SESSION_OP_EXEC_INFO, id);
    open_u32(&b, SESSION_FIELD_WAIT_MS, wait_ms);
    return run(&b);
}

static struct outcome *tracked_read(const char *id, uint64_t out_offset, uint64_t err_offset,
                                    uint64_t length, uint32_t wait_ms) {
    struct builder b;
    tracked_begin(&b, SESSION_OP_EXEC_READ, id);
    open_u64(&b, SESSION_FIELD_OFFSET, out_offset);
    open_u64(&b, SESSION_FIELD_ERR_OFFSET, err_offset);
    if (length != 0) {
        open_u64(&b, SESSION_FIELD_LENGTH, length);
    }
    open_u32(&b, SESSION_FIELD_WAIT_MS, wait_ms);
    return run(&b);
}

static void test_tracked_exec(const char *dir) {
    char records[PATH_MAX];
    snprintf(records, sizeof(records), "%s/exec", dir);
    exec_records_dir = records;

    /* Exit code and both streams are kept after the command ends. */
    struct outcome *o = tracked_start("one", "echo out; echo err >&2; exit 3");
    assert(o->started && o->ok && !o->failed && o->pid > 0);
    o = tracked_info("one", 5000);
    assert(o->ok && o->records == 1);
    assert(record_u64(o, SESSION_RECORD_STATE) == EXEC_EXITED);
    assert(record_u64(o, SESSION_RECORD_EXIT_CODE) == 3);
    assert(record_u64(o, SESSION_RECORD_STDOUT_END) == 4);
    assert(record_u64(o, SESSION_RECORD_STDERR_END) == 4);
    uint32_t len = 0;
    const unsigned char *command = record_field(o, SESSION_RECORD_COMMAND, &len);
    assert(command != NULL && len == 30 && memcmp(command, "echo out; echo err >&2; exit 3", 30) == 0);
    o = tracked_read("one", 0, 0, 0, 0);
    assert(o->ok && strcmp(o->out, "out\n") == 0 && strcmp(o->err, "err\n") == 0);
    o = tracked_read("one", 2, 4, 0, 0);
    assert(o->ok && strcmp(o->out, "t\n") == 0 && o->err_len == 0);

    /* A read waits for output that is not there yet. */
    uint64_t started = now_ms();
    o = tracked_start("late", "sleep 0.3; echo late");
    assert(o->ok);
    o = tracked_read("late", 0, 0, 0, 5000);
    assert(o->ok && strcmp(o->out, "late\n") == 0);
    assert(now_ms() - started >= 250);

    /* A signal reaches the command's process group; a second finds it gone. */
    o = tracked_start("sleeper", "sleep 30 & sleep 30; wait");
    assert(o->ok);
    o = tracked_info("sleeper", 0);
    assert(record_u64(o, SESSION_RECORD_STATE) == EXEC_RUNNING);
    struct builder b;
    tracked_begin(&b, SESSION_OP_EXEC_SIGNAL, "sleeper");
    open_u32(&b, SESSION_FIELD_SIGNAL, SIGTERM);
    o = run(&b);
    assert(o->ok);
    o = tracked_info("sleeper", 5000);
    assert(record_u64(o, SESSION_RECORD_STATE) == EXEC_EXITED);
    assert(record_u64(o, SESSION_RECORD_EXIT_CODE) == 128 + SIGTERM);
    o = run(&b);
    assert(o->failed && o->error == (uint32_t)ESRCH);

    /* While a handler holds the record, the monitor neither publishes the
     * exit nor reaps the command, so its process group id stays taken. */
    o = tracked_start("held", "sleep 0.3");
    assert(o->ok);
    pid_t held_pid = (pid_t)o->pid;
    int held = lock_exec_record("held");
    assert(held >= 0);
    sleep_us(900000);
    o = tracked_info("held", 0);
    assert(record_u64(o, SESSION_RECORD_STATE) == EXEC_RUNNING);
    assert(kill(held_pid, 0) == 0);
    close(held);
    o = tracked_info("held", 5000);
    assert(record_u64(o, SESSION_RECORD_STATE) == EXEC_EXITED);
    for (int i = 0; i < 100 && kill(held_pid, 0) == 0; i++) {
        sleep_us(10000);
    }
    assert(kill(held_pid, 0) < 0 && errno == ESRCH);

    /* Removing a running command kills its group and drops its record. */
    o = tracked_start("doomed", "sleep 30");
    assert(o->ok);
    pid_t doomed = (pid_t)o->pid;
    tracked_begin(&b, SESSION_OP_EXEC_REMOVE, "doomed");
    o = run(&b);
    assert(o->ok);
    /* The monitor reaps the killed command just after recording it. */
    for (int i = 0; i < 100 && kill(-doomed, 0) == 0; i++) {
        sleep_us(10000);
    }
    assert(kill(-doomed, 0) < 0 && errno == ESRCH);
    o = tracked_info("doomed", 0);
    assert(o->failed && o->error == (uint32_t)ENOENT);

    /* Output past what a stream keeps is dropped from the front; offsets
     * stay where they were. */
    o = tracked_start("big", "head -c 3000000 /dev/zero | tr '\\000' x");
    assert(o->ok);
    o = tracked_info("big", 10000);
    assert(record_u64(o, SESSION_RECORD_STDOUT_END) == 3000000);
    uint64_t kept_from = record_u64(o, SESSION_RECORD_STDOUT_START);
    assert(kept_from > 0 && 3000000 - kept_from <= EXEC_OUTPUT_KEEP + SESSION_CHUNK_BYTES);
    o = tracked_read("big", 0, 0, 100, 0);
    assert(o->ok && o->out_len == 100 && o->out[0] == 'x');

    /* An argument vector is listed as its arguments. */
    struct builder argv;
    tracked_begin(&argv, SESSION_OP_EXEC_START, "argv");
    open_text(&argv, SESSION_FIELD_ARG, "sh");
    open_text(&argv, SESSION_FIELD_ARG, "-c");
    open_text(&argv, SESSION_FIELD_ARG, "true");
    o = run(&argv);
    assert(o->ok);
    o = tracked_info("argv", 5000);
    const unsigned char *arg = record_field(o, SESSION_RECORD_ARG, &len);
    assert(arg != NULL && len == 2 && memcmp(arg, "sh", 2) == 0);

    /* Every record is listed. */
    open_begin(&b, SESSION_OP_EXEC_INFO);
    o = run(&b);
    assert(o->ok && o->ok_value == 6 && o->records == 6);

    /* Refusals: a bad or reused id, and a command that cannot start, which
     * leaves no record behind. */
    o = tracked_start("../escape", "true");
    assert(o->failed && o->error == (uint32_t)EINVAL);
    o = tracked_start("one", "true");
    assert(o->failed && o->error == (uint32_t)EEXIST);
    struct builder bad_cwd;
    tracked_begin(&bad_cwd, SESSION_OP_EXEC_START, "nowhere");
    open_text(&bad_cwd, SESSION_FIELD_COMMAND, "true");
    open_text(&bad_cwd, SESSION_FIELD_CWD, "/definitely/not/here");
    o = run(&bad_cwd);
    assert(o->failed && o->error == (uint32_t)ENOENT && strstr(o->message, "chdir") != NULL);
    o = tracked_info("nowhere", 0);
    assert(o->failed && o->error == (uint32_t)ENOENT);

    /* Clean up. */
    const char *ids[] = { "one", "late", "sleeper", "held", "big", "argv" };
    for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
        tracked_begin(&b, SESSION_OP_EXEC_REMOVE, ids[i]);
        o = run(&b);
        assert(o->ok);
    }
    assert(rmdir(records) == 0);
    exec_records_dir = EXEC_RECORDS_DIR;
}

static struct outcome *write_file(const char *path, const char *data, uint32_t flags, int mode) {
    struct builder b;
    open_begin(&b, SESSION_OP_WRITE_FILE);
    open_text(&b, SESSION_FIELD_PATH, path);
    if (flags != 0) {
        open_u32(&b, SESSION_FIELD_FLAGS, flags);
    }
    if (mode >= 0) {
        open_u32(&b, SESSION_FIELD_MODE, (uint32_t)mode);
    }
    struct session s = start_session(&b);
    size_t len = strlen(data);
    size_t half = len / 2;
    /* The handler may already have refused the request and gone. */
    (void)write_pty_frame(s.fd, SESSION_FRAME_DATA, data, (uint32_t)half);
    (void)write_pty_frame(s.fd, SESSION_FRAME_DATA, data + half, (uint32_t)(len - half));
    (void)write_pty_frame(s.fd, SESSION_FRAME_END, NULL, 0);
    static struct outcome o;
    collect(&s, &o);
    end_session(&s);
    return &o;
}

static struct outcome *path_op(uint8_t op, const char *path, const char *path2, uint32_t flags) {
    struct builder b;
    open_begin(&b, op);
    open_text(&b, SESSION_FIELD_PATH, path);
    if (path2 != NULL) {
        open_text(&b, SESSION_FIELD_PATH2, path2);
    }
    if (flags != 0) {
        open_u32(&b, SESSION_FIELD_FLAGS, flags);
    }
    return run(&b);
}

static void assert_stat_is_link(const char *path) {
    struct outcome *o = path_op(SESSION_OP_STAT, path, NULL, 0);
    assert(o->ok && o->out_len == 31 && o->out[0] == 'l');
}

static void test_files(const char *dir) {
    char path[PATH_MAX], other[PATH_MAX], sub[PATH_MAX];
    snprintf(path, sizeof(path), "%s/a/b/hello.txt", dir);
    snprintf(sub, sizeof(sub), "%s/a", dir);

    /* Missing parents fail unless asked for. */
    struct outcome *o = write_file(path, "hello session", 0, -1);
    assert(o->failed && o->error == (uint32_t)ENOENT);
    o = write_file(path, "hello session", SESSION_FLAG_PARENTS, 0600);
    assert(o->ok && o->ok_value == 13);
    struct stat st;
    assert(stat(path, &st) == 0 && (st.st_mode & 07777) == 0600 && st.st_size == 13);

    /* Replacing keeps the existing mode when none is given. */
    o = write_file(path, "second", 0, -1);
    assert(o->ok && o->ok_value == 6);
    assert(stat(path, &st) == 0 && (st.st_mode & 07777) == 0600);

    /* An upload the host abandons leaves the previous contents. */
    struct builder b;
    open_begin(&b, SESSION_OP_WRITE_FILE);
    open_text(&b, SESSION_FIELD_PATH, path);
    struct session s = start_session(&b);
    assert(write_pty_frame(s.fd, SESSION_FRAME_DATA, "partial", 7) == 0);
    end_session(&s);
    char text[64];
    read_whole(path, text, sizeof(text));
    assert(strcmp(text, "second") == 0);

    /* Whole file, then a range. */
    open_begin(&b, SESSION_OP_READ_FILE);
    open_text(&b, SESSION_FIELD_PATH, path);
    o = run(&b);
    assert(o->ok && o->ok_value == 6 && strcmp(o->out, "second") == 0);
    open_begin(&b, SESSION_OP_READ_FILE);
    open_text(&b, SESSION_FIELD_PATH, path);
    open_u64(&b, SESSION_FIELD_OFFSET, 2);
    open_u64(&b, SESSION_FIELD_LENGTH, 3);
    o = run(&b);
    assert(o->ok && o->ok_value == 3 && strcmp(o->out, "con") == 0);

    o = path_op(SESSION_OP_READ_FILE, sub, NULL, 0);
    assert(o->failed && o->error == (uint32_t)EISDIR);
    o = path_op(SESSION_OP_READ_FILE, "/nonexistent/file", NULL, 0);
    assert(o->failed && o->error == (uint32_t)ENOENT);

    /* A write to a symbolic link replaces the file it points at and keeps
     * the link. */
    snprintf(other, sizeof(other), "%s/link", dir);
    assert(symlink(path, other) == 0);
    assert(stat(path, &st) == 0);
    ino_t old_inode = st.st_ino;
    o = write_file(other, "via link", 0, -1);
    assert(o->ok);
    assert(lstat(other, &st) == 0 && S_ISLNK(st.st_mode));
    assert_stat_is_link(other);
    read_whole(path, text, sizeof(text));
    assert(strcmp(text, "via link") == 0);
    /* The target is replaced the way a regular file is: it keeps its mode,
     * and an upload the host abandons leaves its contents. */
    assert(stat(path, &st) == 0 && st.st_ino != old_inode && (st.st_mode & 07777) == 0600);
    open_begin(&b, SESSION_OP_WRITE_FILE);
    open_text(&b, SESSION_FIELD_PATH, other);
    s = start_session(&b);
    assert(write_pty_frame(s.fd, SESSION_FRAME_DATA, "partial", 7) == 0);
    end_session(&s);
    read_whole(path, text, sizeof(text));
    assert(strcmp(text, "via link") == 0);
    assert(lstat(other, &st) == 0 && S_ISLNK(st.st_mode));
    assert(unlink(other) == 0);

    /* A relative link is resolved from the directory it is in, and a link
     * to a link is followed to the end. */
    char chained[PATH_MAX];
    snprintf(other, sizeof(other), "%s/a/b/relative", dir);
    snprintf(chained, sizeof(chained), "%s/chained", dir);
    assert(symlink("hello.txt", other) == 0);
    assert(symlink("a/b/relative", chained) == 0);
    o = write_file(chained, "two hops", 0, -1);
    assert(o->ok && o->ok_value == 8);
    assert(lstat(other, &st) == 0 && S_ISLNK(st.st_mode));
    assert(lstat(chained, &st) == 0 && S_ISLNK(st.st_mode));
    assert_stat_is_link(chained);
    read_whole(path, text, sizeof(text));
    assert(strcmp(text, "two hops") == 0);
    assert(unlink(chained) == 0);
    assert(unlink(other) == 0);
    /* A link that points at itself is an error, not a hang. */
    snprintf(other, sizeof(other), "%s/link", dir);
    assert(symlink(other, other) == 0);
    o = write_file(other, "x", 0, -1);
    assert(o->failed && o->error == (uint32_t)ELOOP);
    assert(unlink(other) == 0);

    /* A link to nothing: a write creates the target, and an abandoned
     * upload leaves neither a target nor a partial file. */
    char missing[PATH_MAX];
    snprintf(missing, sizeof(missing), "%s/a/b/made-by-link", dir);
    assert(symlink(missing, other) == 0);
    assert_stat_is_link(other);
    open_begin(&b, SESSION_OP_WRITE_FILE);
    open_text(&b, SESSION_FIELD_PATH, other);
    s = start_session(&b);
    assert(write_pty_frame(s.fd, SESSION_FRAME_DATA, "partial", 7) == 0);
    end_session(&s);
    assert(access(missing, F_OK) < 0 && errno == ENOENT);
    o = write_file(other, "created", 0, -1);
    assert(o->ok && o->ok_value == 7);
    assert(lstat(other, &st) == 0 && S_ISLNK(st.st_mode));
    assert_stat_is_link(other);
    read_whole(missing, text, sizeof(text));
    assert(strcmp(text, "created") == 0);
    assert(unlink(missing) == 0);
    assert(unlink(other) == 0);

    /* A link to a directory can be inspected, but a file write fails. */
    assert(symlink(sub, other) == 0);
    o = write_file(other, "x", 0, -1);
    assert(o->failed && o->error == (uint32_t)EISDIR);
    assert_stat_is_link(other);
    assert(unlink(other) == 0);

    o = path_op(SESSION_OP_STAT, path, NULL, 0);
    assert(o->ok && o->out_len == 31 && o->out[0] == 'f');
    assert(read_be64((unsigned char *)o->out + 13) == 8);
    o = path_op(SESSION_OP_STAT, sub, NULL, 0);
    assert(o->ok && o->out[0] == 'd');

    /* Listing reports each entry once with its kind and name. */
    snprintf(other, sizeof(other), "%s/a/b/empty", dir);
    o = path_op(SESSION_OP_MKDIR, other, NULL, 0);
    assert(o->ok);
    o = path_op(SESSION_OP_MKDIR, other, NULL, 0);
    assert(o->failed && o->error == (uint32_t)EEXIST);
    o = path_op(SESSION_OP_MKDIR, other, NULL, SESSION_FLAG_PARENTS);
    assert(o->ok);
    snprintf(other, sizeof(other), "%s/a/b", dir);
    o = path_op(SESSION_OP_LIST_DIR, other, NULL, 0);
    assert(o->ok && o->ok_value == 2);
    bool saw_file = false, saw_dir = false;
    for (size_t at = 0; at < o->out_len;) {
        size_t name_len = ((size_t)(unsigned char)o->out[at + 29] << 8) | (unsigned char)o->out[at + 30];
        const char *name = o->out + at + 31;
        if (name_len == 9 && memcmp(name, "hello.txt", 9) == 0) {
            saw_file = o->out[at] == 'f';
        }
        if (name_len == 5 && memcmp(name, "empty", 5) == 0) {
            saw_dir = o->out[at] == 'd';
        }
        at += 31 + name_len;
    }
    assert(saw_file && saw_dir);

    snprintf(other, sizeof(other), "%s/a/b/renamed.txt", dir);
    o = path_op(SESSION_OP_RENAME, path, other, 0);
    assert(o->ok && access(path, F_OK) < 0 && access(other, F_OK) == 0);

    /* A directory with contents needs the recursive flag. */
    o = path_op(SESSION_OP_REMOVE, sub, NULL, 0);
    assert(o->failed && (o->error == (uint32_t)ENOTEMPTY || o->error == (uint32_t)EEXIST));
    o = path_op(SESSION_OP_REMOVE, sub, NULL, SESSION_FLAG_RECURSIVE);
    assert(o->ok && access(sub, F_OK) < 0);
    o = path_op(SESSION_OP_REMOVE, sub, NULL, 0);
    assert(o->failed && o->error == (uint32_t)ENOENT);
    o = path_op(SESSION_OP_REMOVE, "//", NULL, SESSION_FLAG_RECURSIVE);
    assert(o->failed && o->error == (uint32_t)EINVAL);
}

static void test_bad_requests(void) {
    struct builder b;
    open_begin(&b, 200);
    struct outcome *o = run(&b);
    assert(o->failed && o->error == (uint32_t)ENOSYS);

    /* A field that claims more bytes than the frame holds. */
    open_begin(&b, SESSION_OP_EXEC);
    b.bytes[b.len++] = SESSION_FIELD_COMMAND;
    b.bytes[b.len++] = 0;
    b.bytes[b.len++] = 0;
    b.bytes[b.len++] = 1;
    b.bytes[b.len++] = 0;
    o = run(&b);
    assert(o->failed && o->error == (uint32_t)EINVAL);

    /* A path with an embedded NUL would act on a different file. */
    open_begin(&b, SESSION_OP_REMOVE);
    open_bytes(&b, SESSION_FIELD_PATH, "/tmp/x\0/etc", 11);
    o = run(&b);
    assert(o->failed && o->error == (uint32_t)EINVAL);

    open_begin(&b, SESSION_OP_EXEC);
    open_text(&b, SESSION_FIELD_COMMAND, "true");
    open_text(&b, SESSION_FIELD_ENV, "NOEQUALS");
    o = run(&b);
    assert(o->failed && o->error == (uint32_t)EINVAL);

    /* An unknown field is ignored. */
    open_begin(&b, SESSION_OP_EXEC);
    open_text(&b, SESSION_FIELD_COMMAND, "echo ok");
    open_text(&b, 250, "from a newer host");
    o = run(&b);
    assert(o->exited && strcmp(o->out, "ok\n") == 0);
}

static void resolver_is(const char *path, const char *expected) {
    char text[512] = "";
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    assert(fd >= 0);
    ssize_t n = read(fd, text, sizeof(text) - 1);
    assert(n >= 0 && (size_t)n == strlen(expected) && strcmp(text, expected) == 0);
    close(fd);
}

static bool resolver_written(const char *path, char dns[][64], size_t count) {
    /* A change time that no write of this test can produce by itself. */
    struct timespec old[2] = { { .tv_sec = 1000 }, { .tv_sec = 1000 } };
    struct stat st;
    assert(utimensat(AT_FDCWD, path, old, 0) == 0);
    assert(write_resolver_file(path, dns, count) == 0);
    assert(stat(path, &st) == 0);
    return st.st_mtim.tv_sec != 1000;
}

static void test_resolver_file(const char *dir) {
    char path[PATH_MAX], link[PATH_MAX];
    char one[1][64] = { "10.0.0.1" }, two[2][64] = { "10.0.0.1", "10.0.0.2" };
    char other[1][64] = { "10.0.0.9" };
    const char *first = "nameserver 10.0.0.1\n";
    snprintf(path, sizeof(path), "%s/resolv.conf", dir);
    snprintf(link, sizeof(link), "%s/resolv.link", dir);

    assert(write_resolver_file(path, one, 1) == 0);
    resolver_is(path, first);
    /* The same content is not written again, also not through a link. */
    assert(!resolver_written(path, one, 1));
    assert(symlink("resolv.conf", link) == 0);
    assert(!resolver_written(link, one, 1));
    /* Nor does looking at it change its access time, which is older here than
     * its last change, the case in which a read would. */
    struct timespec times[2] = { { .tv_sec = 1000 }, { .tv_nsec = UTIME_OMIT } };
    struct stat st;
    assert(utimensat(AT_FDCWD, path, times, 0) == 0);
    assert(write_resolver_file(path, one, 1) == 0);
    assert(stat(path, &st) == 0 && st.st_atim.tv_sec == 1000);
    /* Same length, longer, shorter: all of them are real changes. */
    assert(resolver_written(path, other, 1));
    resolver_is(path, "nameserver 10.0.0.9\n");
    assert(resolver_written(path, two, 2));
    resolver_is(path, "nameserver 10.0.0.1\nnameserver 10.0.0.2\n");
    assert(resolver_written(link, one, 1));
    resolver_is(path, first);
    /* A file cut short by a crash is completed. */
    assert(truncate(path, 5) == 0);
    assert(resolver_written(path, one, 1));
    resolver_is(path, first);
    /* What cannot be written is reported. */
    assert(write_resolver_file(dir, one, 1) == -1);
    assert(unlink(link) == 0 && unlink(path) == 0);
}

#ifdef __linux__
static bool write_proc(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    bool written = fd >= 0 && write(fd, text, strlen(text)) == (ssize_t)strlen(text);
    if (fd >= 0) close(fd);
    return written;
}

/* Become root of a user and a mount namespace of our own. */
static bool enter_private_namespaces(void) {
    char uids[64], gids[64];
    snprintf(uids, sizeof(uids), "0 %u 1", (unsigned)geteuid());
    snprintf(gids, sizeof(gids), "0 %u 1", (unsigned)getegid());
    return unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0 && write_proc("/proc/self/setgroups", "deny") &&
           write_proc("/proc/self/uid_map", uids) && write_proc("/proc/self/gid_map", gids);
}

/* On a read-only root the resolver is a file on /run mounted over the image's. */
static void test_resolver_on_a_read_only_root(const char *dir) {
    char path[PATH_MAX], cover[PATH_MAX], missing[PATH_MAX];
    char one[1][64] = { "10.0.0.1" }, two[2][64] = { "10.0.0.1", "10.0.0.2" };
    snprintf(path, sizeof(path), "%s/resolv.conf", dir);
    snprintf(missing, sizeof(missing), "%s/missing.conf", dir);
    snprintf(cover, sizeof(cover), "%s.cover", dir);
    fflush(stdout);
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        if (!enter_private_namespaces() || mount("tmpfs", dir, "tmpfs", 0, NULL) < 0) _exit(77);
        assert(write_resolver_file(path, one, 1) == 0);
        assert(mount(NULL, dir, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL) == 0);
        assert(write_resolver_file(path, two, 2) == -1 && errno == EROFS);
        /* What the image already says needs no mount. */
        assert(set_resolver(path, cover, one, 1) == 0 && access(cover, F_OK) < 0);
        assert(set_resolver(path, cover, two, 2) == 0);
        resolver_is(path, "nameserver 10.0.0.1\nnameserver 10.0.0.2\n");
        /* The next change goes through the one mount. */
        assert(set_resolver(path, cover, one, 1) == 0);
        resolver_is(path, "nameserver 10.0.0.1\n");
        assert(umount(path) == 0 && umount(path) < 0);
        /* Nothing to cover. */
        assert(set_resolver(missing, cover, two, 2) == -1 && errno == EROFS);
        assert(unlink(cover) == 0);
        _exit(0);
    }
    int status;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status));
    if (WEXITSTATUS(status) == 77) {
        puts("SKIP: resolver on a read-only root needs user namespaces");
    } else {
        assert(WEXITSTATUS(status) == 0);
    }
}
#endif

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    char dir[] = "/tmp/tarit-session-test-XXXXXX";
    assert(mkdtemp(dir) != NULL);
    test_exec_env_and_cwd();
    test_exec_argv_and_stdin();
    test_exec_without_stdin_reads_end_of_file();
    test_exec_stderr_and_exit_code();
    test_exec_missing_program_and_directory();
    test_exec_signal_reaches_the_process_group();
    test_exec_hangup_kills_the_command();
    test_exec_returns_when_a_background_process_keeps_the_pipes();
    test_exec_large_output();
    test_exec_detached(dir);
    test_files(dir);
    test_tracked_exec(dir);
    test_bad_requests();
    test_resolver_file(dir);
#ifdef __linux__
    test_resolver_on_a_read_only_root(dir);
#endif
    assert(rmdir(dir) == 0);
    puts("SESSION_TESTS_OK");
    return 0;
}
