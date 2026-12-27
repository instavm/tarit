import assert from "node:assert/strict";
import test from "node:test";

import { CommandFailed, EventsTruncated, Sandbox, Secrets, Volumes, followEvents, TaritApiError, type ExecEvent } from "../../typescript/src/index.js";
import type { components } from "../../typescript/src/generated/schema.js";

const vmId = "11111111-1111-4111-8111-111111111111";
const childA = "22222222-2222-4222-8222-222222222222";
const childB = "33333333-3333-4333-8333-333333333333";
const snapshot = "44444444-4444-4444-8444-444444444444";
const older = "55555555-5555-4555-8555-555555555555";
const now = "2026-08-31T00:00:00Z";
const vmPath = `/v1/vms/${vmId}`;

interface Seen {
  method: string;
  path: string;
  query: Record<string, string>;
  headers: Headers;
  body: Uint8Array<ArrayBuffer>;
}

type Handler = (seen: Seen) => Response;

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

function vm(id = vmId, status = "running") {
  return { id, status, revision: 1, memory_mib: 512, vcpus: 1, created_at: now, updated_at: now };
}

function execResult(fields: Record<string, unknown> = {}) {
  return {
    exit_code: 0,
    stdout: "",
    stderr: "",
    stdout_truncated: false,
    stderr_truncated: false,
    duration_ms: 3,
    pid: 41,
    timed_out: false,
    ...fields,
  };
}

function sse(...events: [string, Record<string, unknown>][]): string {
  return events.map(([name, data]) => `event: ${name}\ndata: ${JSON.stringify(data)}\n\n`).join("");
}

/** Records every request and answers from a table of `METHOD path` handlers. */
function server(routes: Record<string, Handler>) {
  const requests: Seen[] = [];
  const fetch: typeof globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    const seen: Seen = {
      method: request.method,
      path: url.pathname,
      query: Object.fromEntries(url.searchParams),
      headers: request.headers,
      body: new Uint8Array(await request.arrayBuffer()),
    };
    requests.push(seen);
    const handler = routes[`${seen.method} ${seen.path}`];
    return handler === undefined ? json(404, { error: `no route for ${seen.method} ${seen.path}` }) : handler(seen);
  };
  const bodies = (method: string, path: string) =>
    requests
      .filter((seen) => seen.method === method && seen.path === path)
      .map((seen) => (seen.body.length === 0 ? {} : (JSON.parse(new TextDecoder().decode(seen.body)) as unknown)));
  return { requests, bodies, options: { baseUrl: "http://tarit.test/", apiKey: "key", fetch } };
}

async function connected(routes: Record<string, Handler>) {
  const fake = server({ [`GET ${vmPath}`]: () => json(200, vm()), ...routes });
  const sandbox = await Sandbox.connect(vmId, fake.options);
  fake.requests.length = 0;
  return { sandbox, ...fake };
}

test("import a root image, checkpoint a paused VM and roll back by revision", async () => {
  const disk = { id: childA, name: "root", revision: 1, size_bytes: 67108864, status: "available", provider: "local_block" };
  const route = `/v1/volumes/${childA}/rollback`;
  const fake = server({
    "POST /v1/volumes": () => json(201, disk),
    [`POST ${route}`]: () => json(200, { ...disk, revision: 3 }),
  });
  const disks = new Volumes(fake.options);
  const root = await disks.create("root", { sourceImage: "@default" });
  await disks.create("saved", { sourceVmId: vmId, sourceVolumeId: root.id, snapshot: true });
  assert.deepEqual(fake.bodies("POST", "/v1/volumes"), [
    { name: "root", source_image: "@default" },
    { name: "saved", source_vm_id: vmId, source_volume_id: root.id, snapshot: true },
  ]);
  const restored = await disks.rollback(root.id, { sourceVolumeId: childB, expectedRevision: root.revision });
  assert.equal(restored.revision, 3);
  assert.deepEqual(fake.bodies("POST", route), [{ source_volume_id: childB, expected_revision: 1 }]);
});

test("clone and mount a volume, propagate busy deletes and accept a missing disk", async () => {
  const disk = { id: childA, name: "work", size_bytes: 67108864, status: "available", provider: "local_block" };
  const fake = server({
    "POST /v1/volumes": () => json(200, disk),
    "GET /v1/volumes": () => json(200, [disk]),
    [`GET /v1/volumes/${childA}`]: () => json(200, disk),
    [`DELETE /v1/volumes/${childA}`]: () => json(409, { error: "attached" }),
    "POST /v1/vms": () => json(201, vm()),
    [`DELETE ${vmPath}`]: () => new Response(null, { status: 204 }),
  });
  const disks = new Volumes(fake.options);
  const copy = await disks.create("work", { sizeBytes: 67108864, id: childA, sourceVolumeId: childB });
  assert.equal(copy.sizeBytes, 67108864);
  assert.deepEqual(await disks.list(), [await disks.get(copy.id)]);
  assert.deepEqual(fake.bodies("POST", "/v1/volumes"), [
    { name: "work", size_bytes: 67108864, id: childA, source_volume_id: childB },
  ]);
  const sandbox = await Sandbox.create({
    ...fake.options,
    volumes: [{ volumeId: copy.id, mode: "read_only", mountPath: "/data" }],
  });
  assert.deepEqual(fake.bodies("POST", "/v1/vms"), [
    { volumes: [{ volume_id: childA, mode: "read_only", mount_path: "/data" }] },
  ]);
  await assert.rejects(disks.delete(copy.id), (error) => error instanceof TaritApiError && error.status === 409);
  await sandbox.delete();
  await disks.delete(childB);
  await assert.rejects(disks.delete(".."), TypeError);
});

test("a volume clone of itself is refused before sending", async () => {
  const fake = server({});
  const disks = new Volumes(fake.options);
  await assert.rejects(
    disks.create("work", { sizeBytes: 67108864, id: childA, sourceVolumeId: childA.toUpperCase() }),
    TypeError,
  );
  // Every spelling the server reads as the same UUID.
  const simple = childA.replaceAll("-", "");
  for (const [id, source] of [
    [childA, simple],
    [simple.toUpperCase(), childA],
    [`{${childA.toUpperCase()}}`, simple],
    [simple, `urn:uuid:${childA}`],
  ] as [string, string][]) {
    await assert.rejects(disks.create("work", { sizeBytes: 67108864, id, sourceVolumeId: source }), TypeError);
  }
  assert.equal(fake.requests.length, 0);
});

test("create sends only what was asked, with the API key", async () => {
  const fake = server({ "POST /v1/vms": () => json(201, vm()), [`DELETE ${vmPath}`]: () => new Response(null, { status: 204 }) });
  const sandbox = await Sandbox.create({
    ...fake.options,
    memoryMib: 512,
    idleTimeoutSecs: 300,
    egress: ["pypi.org:443", "1.1.1.1:53/udp"],
  });
  assert.equal(sandbox.id, vmId);
  assert.deepEqual(fake.bodies("POST", "/v1/vms"), [
    { memory_mib: 512, idle_timeout_secs: 300, egress: { allowlist: ["pypi.org:443", "1.1.1.1:53/udp"] } },
  ]);
  assert.equal(fake.requests[0]?.headers.get("X-API-Key"), "key");
  await sandbox.delete();
  assert.equal(fake.requests.at(-1)?.method, "DELETE");
});

test("a sandbox made without an address or key says which one is missing", async () => {
  const saved = { url: process.env.TARIT_URL, key: process.env.TARIT_API_KEY };
  delete process.env.TARIT_URL;
  delete process.env.TARIT_API_KEY;
  try {
    await assert.rejects(Sandbox.create(), /TARIT_URL/);
    process.env.TARIT_URL = "http://tarit.test";
    await assert.rejects(Sandbox.create(), /TARIT_API_KEY/);
  } finally {
    if (saved.url === undefined) delete process.env.TARIT_URL;
    else process.env.TARIT_URL = saved.url;
    if (saved.key !== undefined) process.env.TARIT_API_KEY = saved.key;
  }
});

test("connect checks that the sandbox exists and reports the server's reason", async () => {
  const fake = server({});
  await assert.rejects(Sandbox.connect(vmId, fake.options), (error: unknown) => {
    assert.ok(error instanceof TaritApiError);
    assert.equal(error.status, 404);
    assert.match(error.message, /no route/);
    return true;
  });
});

test("run maps a shell string and an argument vector", async () => {
  const { sandbox, bodies } = await connected({ [`POST ${vmPath}/exec`]: () => json(200, execResult({ stdout: "hi\n" })) });
  const result = await sandbox.run("echo hi", { env: { A: "1" }, cwd: "/work", stdin: "in", timeoutMs: 2500 });
  assert.deepEqual([result.ok, result.stdout, result.exitCode, result.pid], [true, "hi\n", 0, 41]);
  await sandbox.run(["ls", "-l", "a b"], { stdin: new Uint8Array([0, 255]), uid: 1000, gid: 1000 });
  assert.deepEqual(bodies("POST", `${vmPath}/exec`), [
    { command: "echo hi", env: { A: "1" }, cwd: "/work", stdin: "in", timeout_ms: 2500 },
    { argv: ["ls", "-l", "a b"], stdin_base64: "AP8=", uid: 1000, gid: 1000 },
  ]);
});

test("a failing command resolves unless check is set", async () => {
  const { sandbox } = await connected({
    [`POST ${vmPath}/exec`]: () => json(200, execResult({ exit_code: 2, stderr: "no such file\n" })),
  });
  assert.equal((await sandbox.run("cat missing")).ok, false);
  await assert.rejects(sandbox.run("cat missing", { check: true }), (error: unknown) => {
    assert.ok(error instanceof CommandFailed);
    assert.equal(error.result.exitCode, 2);
    assert.match(error.message, /exited with status 2: no such file/);
    return true;
  });
});

test("stream yields events in order across chunk boundaries and skips keep-alives", async () => {
  const text =
    ": keep-alive\n\n" +
    sse(["start", { pid: 7 }], ["stdout", { data: "a\n" }], ["stderr", { data: "warn" }]) +
    ":\n\n" +
    sse(["stdout", { data: "ü" }], ["exit", { exit_code: 3, timed_out: false, duration_ms: 12 }]);
  const bytes = new TextEncoder().encode(text);
  const { sandbox, requests } = await connected({
    [`POST ${vmPath}/exec`]: () =>
      new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            // Seven-byte chunks split lines, events and a two-byte character.
            for (let offset = 0; offset < bytes.length; offset += 7) controller.enqueue(bytes.slice(offset, offset + 7));
            controller.close();
          },
        }),
        { status: 200, headers: { "Content-Type": "text/event-stream" } },
      ),
  });
  const events: ExecEvent[] = [];
  for await (const event of sandbox.stream("make")) events.push(event);
  assert.deepEqual(events, [
    { type: "start", pid: 7 },
    { type: "stdout", data: "a\n" },
    { type: "stderr", data: "warn" },
    { type: "stdout", data: "ü" },
    { type: "exit", exitCode: 3, timedOut: false, durationMs: 12, ok: false },
  ]);
  assert.equal(requests[0]?.headers.get("Accept"), "text/event-stream");
});

test("stream rejects on an error event, a cut stream and a refusal", async () => {
  const cases: [Response, RegExp][] = [
    [new Response(sse(["start", { pid: 7 }], ["error", { error: "guest agent gone" }])), /gone/],
    [new Response(sse(["start", { pid: 7 }], ["stdout", { data: "x" }])), /before the command exited/],
    [json(409, { error: "VM is not running" }), /not running/],
  ];
  for (const [response, message] of cases) {
    const { sandbox } = await connected({ [`POST ${vmPath}/exec`]: () => response });
    await assert.rejects(async () => {
      for await (const _event of sandbox.stream("make")) void _event;
    }, message);
  }
});

test("leaving a stream early cancels the response body", async () => {
  let cancelled = false;
  const { sandbox } = await connected({
    [`POST ${vmPath}/exec`]: () =>
      new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new TextEncoder().encode(sse(["start", { pid: 7 }], ["stdout", { data: "a" }])));
          },
          cancel() {
            cancelled = true;
          },
        }),
      ),
  });
  for await (const event of sandbox.stream("yes")) {
    if (event.type === "stdout") break;
  }
  assert.equal(cancelled, true);
});

test("spawn returns the process id", async () => {
  const { sandbox, bodies } = await connected({
    [`POST ${vmPath}/exec`]: () => json(200, execResult({ exit_code: null, pid: 99 })),
  });
  assert.equal(await sandbox.spawn("node server.js", { logPath: "/tmp/server.log", cwd: "/srv" }), 99);
  assert.deepEqual(bodies("POST", `${vmPath}/exec`), [
    { command: "node server.js", cwd: "/srv", background: true, log_path: "/tmp/server.log" },
  ]);
});

function processInfo(fields: Record<string, unknown> = {}) {
  return {
    exec_id: "e1",
    pid: 99,
    status: "running",
    exit_code: null,
    started_at: now,
    ended_at: null,
    command: "make",
    argv: null,
    stdout_bytes: 0,
    stderr_bytes: 0,
    ...fields,
  };
}

function processOutput(stdout: string, start: number, complete: boolean, info: Record<string, unknown> = {}) {
  return {
    exec: processInfo(info),
    stdout,
    stderr: "",
    stdout_offset: start,
    stdout_next_offset: start + new TextEncoder().encode(stdout).length,
    stderr_offset: 0,
    stderr_next_offset: 0,
    complete,
  };
}

test("start returns a handle that waits, reads and kills", async () => {
  const polls = [processInfo(), processInfo({ status: "exited", exit_code: 2, ended_at: now })];
  const chunks = [processOutput("bui", 0, false), processOutput("lt\n", 3, true, { status: "exited", exit_code: 2 })];
  const { sandbox, requests, bodies } = await connected({
    [`POST ${vmPath}/exec`]: () => json(200, execResult({ exit_code: null, pid: 99, exec_id: "e1" })),
    [`GET ${vmPath}/exec/e1`]: () => json(200, polls.shift()),
    [`GET ${vmPath}/exec/e1/output`]: () => json(200, chunks.shift()),
    [`POST ${vmPath}/exec/e1/kill`]: () => new Response(null, { status: 204 }),
    [`DELETE ${vmPath}/exec/e1`]: () => new Response(null, { status: 204 }),
    [`GET ${vmPath}/exec`]: () => json(200, { commands: [processInfo({ command: null, argv: ["make"] })] }),
  });
  const process = await sandbox.start("make", { logPath: "/tmp/build.log" });
  assert.equal(process.id, "e1");
  assert.equal(process.pid, 99);
  const done = await process.wait();
  assert.equal(done.status, "exited");
  assert.equal(done.exitCode, 2);
  const seen = [];
  for await (const chunk of process.logs()) seen.push(chunk);
  assert.deepEqual(seen, [
    { type: "stdout", data: "bui" },
    { type: "stdout", data: "lt\n" },
  ]);
  await process.kill("TERM");
  await process.remove();
  const listed = await sandbox.processes();
  assert.deepEqual(listed[0]?.argv, ["make"]);
  assert.equal(listed[0]?.command, null);
  assert.deepEqual(bodies("POST", `${vmPath}/exec`), [{ command: "make", background: true, log_path: "/tmp/build.log" }]);
  assert.deepEqual(bodies("POST", `${vmPath}/exec/e1/kill`), [{ signal: "TERM" }]);
  assert.deepEqual(
    requests.filter((seen) => seen.path.endsWith("/output")).map((seen) => seen.query.stdout_offset),
    ["0", "3"],
  );
});

test("a process id that could leave its path is refused", async () => {
  const { sandbox, requests } = await connected({});
  for (const bad of [`../../${vmId}`, "", "a/b", "x".repeat(65), "e1?x=1"]) {
    assert.throws(() => sandbox.process(bad), TypeError, bad);
  }
  assert.equal(sandbox.process("e1-A_9").id, "e1-A_9");
  assert.deepEqual(requests, []);
});

test("start reports an agent that cannot track commands", async () => {
  const { sandbox } = await connected({
    [`POST ${vmPath}/exec`]: () => json(200, execResult({ exit_code: null, pid: 5, exec_id: null })),
  });
  await assert.rejects(sandbox.start("sleep 9"), /pid 5/);
});

test("an empty label map overrides labels in options", async () => {
  const fake = server({ "POST /v1/vms": () => json(201, vm()) });
  await Sandbox.create({ ...fake.options, labels: {}, options: { labels: { user: "old" } } });
  assert.deepEqual(fake.bodies("POST", "/v1/vms"), [{ labels: {} }]);
});

test("an empty env overrides env in options", async () => {
  const fake = server({ "POST /v1/vms": () => json(201, vm()) });
  await Sandbox.create({ ...fake.options, env: {}, options: { env: { OLD: "1" } } });
  assert.deepEqual(fake.bodies("POST", "/v1/vms"), [{ env: {} }]);
});

test("files round trip", async () => {
  const entry = { name: "a.txt", type: "file", size: 5, mode: "0644", uid: 0, gid: 0, modified_at: now };
  const stored = new Map<string, Uint8Array<ArrayBuffer>>();
  const { sandbox, requests, bodies } = await connected({
    [`PUT ${vmPath}/files`]: (seen) => {
      stored.set(seen.query.path ?? "", seen.body);
      return json(200, { path: seen.query.path, bytes_written: seen.body.length });
    },
    [`GET ${vmPath}/files`]: (seen) => {
      const data = stored.get(seen.query.path ?? "");
      return data === undefined ? json(404, { error: "no such file" }) : new Response(data);
    },
    [`DELETE ${vmPath}/files`]: () => new Response(null, { status: 204 }),
    [`GET ${vmPath}/files/list`]: () => json(200, { path: "/work", entries: [entry, { ...entry, name: "d", type: "dir" }] }),
    [`GET ${vmPath}/files/stat`]: (seen) =>
      stored.has(seen.query.path ?? "") ? json(200, { ...entry, name: "" }) : json(404, { error: "no such file" }),
    [`POST ${vmPath}/files/mkdir`]: () => new Response(null, { status: 204 }),
    [`POST ${vmPath}/files/move`]: () => new Response(null, { status: 204 }),
  });
  const files = sandbox.files;
  assert.equal(await files.write("/work/a.txt", "héllo", { parents: true, mode: "0600" }), 6);
  assert.equal(await files.readText("/work/a.txt"), "héllo");
  assert.equal(await files.write("/work/b.bin", new Uint8Array([0, 1])), 2);
  assert.deepEqual(await files.read("/work/b.bin", { offset: 1, length: 1 }), new Uint8Array([0, 1]));
  assert.deepEqual(
    (await files.list("/work")).map((item) => [item.path, item.type]),
    [
      ["/work/a.txt", "file"],
      ["/work/d", "dir"],
    ],
  );
  const stat = await files.stat("/work/a.txt");
  assert.deepEqual([stat.path, stat.name, stat.size, stat.mode], ["/work/a.txt", "a.txt", 5, "0644"]);
  assert.equal(await files.exists("/work/a.txt"), true);
  assert.equal(await files.exists("/work/none"), false);
  await files.mkdir("/work/deep/er");
  await files.move("/work/a.txt", "/work/c.txt");
  await files.remove("/work", { recursive: true });
  await assert.rejects(files.read("/work/none"), /HTTP 404: no such file/);

  assert.deepEqual(requests[0]?.query, { path: "/work/a.txt", mode: "0600", parents: "true" });
  assert.equal(requests[0]?.headers.get("Content-Type"), "application/octet-stream");
  assert.deepEqual(requests.find((seen) => seen.query.offset !== undefined)?.query, {
    path: "/work/b.bin",
    offset: "1",
    length: "1",
  });
  assert.deepEqual(bodies("POST", `${vmPath}/files/mkdir`), [{ path: "/work/deep/er", parents: true }]);
  assert.deepEqual(bodies("POST", `${vmPath}/files/move`), [{ from: "/work/a.txt", to: "/work/c.txt" }]);
  assert.deepEqual(requests.find((seen) => seen.method === "DELETE")?.query, { path: "/work", recursive: "true" });
});

test("checkpoint, list and rollback", async () => {
  const { sandbox, bodies } = await connected({
    [`POST ${vmPath}/snapshot`]: () => json(200, { snapshot_id: snapshot, parent_snapshot_id: older, name: "clean" }),
    [`GET ${vmPath}/snapshots`]: () =>
      json(200, {
        vm_id: vmId,
        head_snapshot_id: snapshot,
        snapshots: [
          {
            snapshot_id: snapshot,
            source_vm_id: vmId,
            created_at: now,
            parent_snapshot_id: older,
            name: "clean",
            size_bytes: 4096,
            allocated_bytes: 512,
          },
          { snapshot_id: older, source_vm_id: vmId, created_at: now },
        ],
      }),
    [`POST ${vmPath}/rollback`]: () => json(200, vm()),
    [`DELETE /v1/snapshots/${older}`]: () => new Response(null, { status: 204 }),
    [`DELETE /v1/snapshots/${snapshot}`]: () => json(409, { error: "snapshot is still referenced" }),
  });
  await sandbox.deleteCheckpoint(older);
  await assert.rejects(sandbox.deleteCheckpoint(snapshot), /HTTP 409: snapshot is still referenced/);
  const taken = await sandbox.checkpoint("clean");
  assert.deepEqual(taken, { id: snapshot, name: "clean", parentId: older, sourceVmId: vmId, isHead: false });
  await sandbox.checkpoint();
  assert.deepEqual(
    (await sandbox.checkpoints()).map((item) => [item.id, item.isHead, item.name]),
    [
      [snapshot, true, "clean"],
      [older, false, undefined],
    ],
  );
  const head = await sandbox.head();
  assert.deepEqual([head?.sizeBytes, head?.allocatedBytes], [4096, 512]);
  assert.equal("allocatedBytes" in (await sandbox.checkpoints())[1]!, false);
  assert.equal((await sandbox.rollback(taken)).status, "running");
  await sandbox.rollback(older);
  assert.deepEqual(bodies("POST", `${vmPath}/snapshot`), [{ name: "clean" }, {}]);
  assert.deepEqual(bodies("POST", `${vmPath}/rollback`), [{ snapshot_id: snapshot }, { snapshot_id: older }]);
});

test("fork one and many, and restore", async () => {
  const replies = [
    // An older server answers without `vms`.
    { source_vm_id: vmId, vm: vm(childA) },
    { source_vm_id: vmId, vm: vm(childA), vms: [vm(childA), vm(childB)], snapshot_id: snapshot },
  ];
  const { sandbox, bodies, options } = await connected({
    [`POST ${vmPath}/fork`]: () => json(200, replies.shift()),
    "POST /v1/restore": () => json(201, vm(childB)),
    [`GET /v1/vms/${childA}`]: () => json(200, vm(childA, "hibernated")),
  });
  const child = await sandbox.fork();
  assert.equal(child.id, childA);
  // A child talks to the same server with the same key.
  assert.equal((await child.info()).status, "hibernated");
  const children = await sandbox.forkMany(2, { keepCheckpoint: true });
  assert.deepEqual(
    children.map((item) => item.id),
    [childA, childB],
  );
  await assert.rejects(sandbox.forkMany(0), RangeError);
  assert.deepEqual(bodies("POST", `${vmPath}/fork`), [{}, { count: 2, keep_snapshot: true }]);

  assert.equal((await Sandbox.restore(snapshot, options)).id, childB);
  assert.deepEqual(bodies("POST", "/v1/restore"), [{ snapshot_id: snapshot }]);
});

test("hibernate, resume and idle timeout", async () => {
  const idle = { vm_id: vmId, idle_timeout_secs: 60, in_use: false, idle_secs: 4 };
  const { sandbox, bodies } = await connected({
    [`POST ${vmPath}/hibernate`]: () => json(200, vm(vmId, "hibernated")),
    [`POST ${vmPath}/resume`]: () => json(200, vm()),
    [`PUT ${vmPath}/idle-policy`]: () => json(200, idle),
    [`GET ${vmPath}/idle-policy`]: () => json(200, { ...idle, idle_timeout_secs: null, idle_secs: null }),
  });
  assert.equal((await sandbox.hibernate()).status, "hibernated");
  assert.equal((await sandbox.resume()).status, "running");
  assert.deepEqual(await sandbox.setIdleTimeout(60), { timeoutSecs: 60, inUse: false, idleSecs: 4 });
  assert.equal((await sandbox.idle()).timeoutSecs, null);
  await sandbox.setIdleTimeout(null);
  assert.deepEqual(bodies("PUT", `${vmPath}/idle-policy`), [{ idle_timeout_secs: 60 }, { idle_timeout_secs: null }]);
});

test("setEgress retries a lost race and returns the resolved view", async () => {
  const revisions = [2, 3];
  const puts = [json(409, { error: "revision mismatch" }), json(200, {})];
  const { sandbox, bodies } = await connected({
    [`GET ${vmPath}/egress-policy`]: () => json(200, { revision: revisions.shift() }),
    [`PUT ${vmPath}/egress-policy`]: () => puts.shift() ?? json(500, {}),
    [`GET ${vmPath}/egress-policy/resolved`]: () =>
      json(200, {
        vm_id: vmId,
        revision: 4,
        allow_existing: false,
        rules: [
          { rule: "pypi.org:443", kind: "domain", addresses: ["151.101.0.223"], resolved_at: now },
          { rule: "nope.invalid", kind: "domain", addresses: [], error: "no such name" },
          { rule: "10.0.0.0/8", kind: "address" },
        ],
        applied: ["151.101.0.223:443/tcp", "10.0.0.0/8"],
        refresh_interval_secs: 30,
        hold_secs: 3600,
      }),
  });
  const egress = await sandbox.setEgress(["pypi.org:443", "nope.invalid", "10.0.0.0/8"]);
  assert.deepEqual(
    (bodies("PUT", `${vmPath}/egress-policy`) as { expected_revision: number }[]).map((body) => body.expected_revision),
    [2, 3],
  );
  assert.deepEqual(egress.allowlist, ["pypi.org:443", "nope.invalid", "10.0.0.0/8"]);
  assert.deepEqual(egress.rules[0], {
    rule: "pypi.org:443",
    kind: "domain",
    addresses: ["151.101.0.223"],
    resolvedAt: now,
  });
  assert.equal(egress.rules[1]?.error, "no such name");
  assert.deepEqual(egress.applied, ["151.101.0.223:443/tcp", "10.0.0.0/8"]);
  assert.deepEqual([egress.refreshIntervalSecs, egress.holdSecs, egress.revision], [30, 3600, 4]);
});

test("setEgress reports a refused policy without retrying", async () => {
  const { sandbox, bodies } = await connected({
    [`GET ${vmPath}/egress-policy`]: () => json(200, { revision: 1 }),
    [`PUT ${vmPath}/egress-policy`]: () => json(400, { error: "wildcards are not supported" }),
  });
  await assert.rejects(sandbox.setEgress(["*.example.com"]), /wildcards/);
  assert.equal(bodies("PUT", `${vmPath}/egress-policy`).length, 1);
});

test("an empty secrets list overrides options, names are checked, and a put never follows a redirect", async () => {
  const fake = server({
    "POST /v1/vms": () => json(201, vm()),
    "PUT /v1/secrets/openai": () => json(200, { name: "openai", version: 1, hosts: ["a.example"], header: "authorization", format: "{value}" }),
  });
  const redirects: (RequestRedirect | undefined)[] = [];
  const fetch: typeof globalThis.fetch = (input, init) => {
    redirects.push(init?.redirect);
    return fake.options.fetch(input, init);
  };
  const options = { ...fake.options, fetch };
  await Sandbox.create({ ...options, secrets: [], options: { secrets: ["inherited"] } });
  assert.deepEqual(fake.bodies("POST", "/v1/vms"), [{ secrets: [] }]);
  const secrets = new Secrets(options);
  for (const bad of ["", "../vms", "a/b", ".hidden", "x".repeat(65)]) {
    await assert.rejects(secrets.delete(bad), TypeError, bad);
  }
  await secrets.put("openai", "sk-1", { hosts: ["a.example"] });
  assert.equal(redirects.at(-1), "error");
  assert.equal(fake.requests.length, 2);
});

test("secrets send only what was given and sandboxes take them at create", async () => {
  const secret = {
    name: "openai",
    version: 1,
    hosts: ["api.openai.com"],
    header: "authorization",
    format: "Bearer {value}",
    created_at: "2026-08-31T00:00:00Z",
    updated_at: "2026-08-31T00:00:00Z",
  };
  const fake = server({
    "PUT /v1/secrets/openai": () => json(200, secret),
    "GET /v1/secrets": () => json(200, { secrets: [secret] }),
    "DELETE /v1/secrets/gone": () => json(404, { error: "secret not found" }),
    "POST /v1/vms": () => json(201, vm()),
    [`PUT ${vmPath}/secrets`]: () => json(200, { secrets: [] }),
  });
  const secrets = new Secrets(fake.options);
  const stored = await secrets.put("openai", "sk-1", { hosts: ["api.openai.com"] });
  assert.equal(stored.format, "Bearer {value}");
  assert.deepEqual((await secrets.list()).map((item) => item.name), ["openai"]);
  await secrets.delete("gone");
  const sandbox = await Sandbox.create({ ...fake.options, secrets: ["openai"] });
  assert.deepEqual(await sandbox.setSecrets([]), []);
  assert.deepEqual(fake.bodies("PUT", "/v1/secrets/openai"), [{ value: "sk-1", hosts: ["api.openai.com"] }]);
  assert.deepEqual(fake.bodies("POST", "/v1/vms"), [{ secrets: ["openai"] }]);
  assert.deepEqual(fake.bodies("PUT", `${vmPath}/secrets`), [{ secrets: [] }]);
});

test("an egress exit is chosen at create and can be changed", async () => {
  const fake = server({
    "POST /v1/vms": () => json(201, vm()),
    [`GET ${vmPath}/egress-exit`]: () => json(200, { exit: "static-a" }),
    [`PUT ${vmPath}/egress-exit`]: () => json(200, { exit: null }),
  });
  const sandbox = await Sandbox.create({ ...fake.options, egressExit: "static-a" });
  assert.equal(await sandbox.egressExit(), "static-a");
  await sandbox.setEgressExit(null);
  assert.deepEqual(fake.bodies("POST", "/v1/vms"), [{ egress_exit: "static-a" }]);
  assert.deepEqual(fake.bodies("PUT", `${vmPath}/egress-exit`), [{ exit: null }]);
});

test("followEvents reads on from each page's cursor", async () => {
  const event = (cursor: number, status: string) => ({ cursor, type: "vm.status", vm_id: vmId, status, at: "2026-08-31T00:00:00Z" });
  const pages = [
    { events: [event(4, "creating"), event(5, "running")], cursor: 5, truncated: false },
    { events: [], cursor: 5, truncated: false },
    { events: [event(9, "hibernated")], cursor: 9, truncated: false },
  ];
  const fake = server({ "GET /v1/events": () => json(200, pages.shift()) });
  const seen = [];
  for await (const item of followEvents({ ...fake.options, after: 3, vmId })) {
    seen.push(`${item.cursor}:${item.status}`);
    if (seen.length === 3) break;
  }
  assert.deepEqual(seen, ["4:creating", "5:running", "9:hibernated"]);
  assert.deepEqual(fake.requests.map((seen) => seen.query.after), ["3", "5", "5"]);
  assert.ok(fake.requests.every((seen) => seen.query.vm_id === vmId && seen.query.wait_secs === "25"));
});

test("a gap in the event feed throws with where to resume", async () => {
  const fake = server({
    "GET /v1/events": () =>
      json(200, { events: [{ cursor: 40, type: "vm.status", vm_id: vmId, status: "running", at: "2026-08-31T00:00:00Z" }], cursor: 40, truncated: true, node: "n1" }),
  });
  await assert.rejects(
    async () => {
      for await (const item of followEvents({ ...fake.options, after: 3 })) void item;
    },
    (error: unknown) => error instanceof EventsTruncated && error.after === 39,
  );
});

test("env is sent at create and can be replaced", async () => {
  const fake = server({
    "POST /v1/vms": () => json(201, vm()),
    [`PUT ${vmPath}/env`]: () => json(200, { env: {} }),
    [`GET ${vmPath}/env`]: () => json(200, { env: { CI: "1" } }),
  });
  const sandbox = await Sandbox.create({ ...fake.options, env: { CI: "1" } });
  assert.deepEqual(await sandbox.env(), { CI: "1" });
  assert.deepEqual(await sandbox.setEnv({}), {});
  assert.deepEqual(fake.bodies("POST", "/v1/vms"), [{ env: { CI: "1" } }]);
  assert.deepEqual(fake.bodies("PUT", `${vmPath}/env`), [{ env: {} }]);
});

test("labels find sandboxes and delete can keep a checkpoint", async () => {
  const fake = server({
    "POST /v1/vms": () => json(201, vm()),
    "GET /v1/vms": () => json(200, [{ ...vm(), labels: { user: "u-1" } }]),
    [`DELETE ${vmPath}`]: () => json(200, { checkpoint: { snapshot_id: "44444444-4444-4444-8444-444444444444", name: "before delete" } }),
  });
  const sandbox = await Sandbox.create({ ...fake.options, labels: { user: "u-1" } });
  const found = await Sandbox.find({ user: "u-1", tier: "free" }, fake.options);
  assert.deepEqual(found.map((item) => item.labels), [{ user: "u-1" }]);
  const listing = fake.requests.find((seen) => seen.method === "GET");
  assert.equal(listing?.path, "/v1/vms");
  const checkpoint = await sandbox.delete({ checkpoint: true });
  assert.equal(checkpoint?.name, "before delete");
  assert.equal(fake.requests.at(-1)?.query.checkpoint, "true");
  assert.deepEqual(fake.bodies("POST", "/v1/vms"), [{ labels: { user: "u-1" } }]);
});

// Servers that do not know `warm_only` refuse a request that has it, so the generated type must
// not ask for it. This fails to compile if it does.
const plainCreate: components["schemas"]["CreateVmRequest"] = { memory_mib: 256, vcpus: 1, record: false };

test("a refused warm-only create rejects at once", async () => {
  assert.ok(!("warm_only" in plainCreate));
  const fake = server({
    "POST /v1/vms": () => json(429, { error: "no warm VM: this node keeps no warm pool", code: "no_warm_vm" }),
  });
  await assert.rejects(Sandbox.create({ ...fake.options, warmOnly: true }), /no warm VM/);
  assert.deepEqual(fake.bodies("POST", "/v1/vms"), [{ warm_only: true }]);
});

test("recording is asked for at create and recordings are read", async () => {
  const id = "44444444-4444-4444-8444-444444444444";
  const fake = server({
    "POST /v1/vms": () => json(201, vm()),
    [`GET ${vmPath}/recordings`]: () =>
      json(200, { recordings: [{ id, kind: "pty", summary: "bash", started_at: "2026-08-31T00:00:00Z", bytes: 9, truncated: false }] }),
    [`GET ${vmPath}/recordings/${id}`]: () => new Response("[0.1,\"o\",\"$\"]\n", { status: 200 }),
  });
  const sandbox = await Sandbox.create({ ...fake.options, record: true });
  const items = await sandbox.recordings({ kind: "pty" });
  assert.equal(items[0]?.summary, "bash");
  const content = new TextDecoder().decode(await sandbox.recording(items[0]!));
  assert.ok(content.includes('"o"'));
  assert.deepEqual(fake.bodies("POST", "/v1/vms"), [{ record: true }]);
  assert.equal(fake.requests.find((seen) => seen.path === `${vmPath}/recordings`)?.query.kind, "pty");
});
