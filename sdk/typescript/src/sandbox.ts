import type { components } from "./generated/schema.js";
import { TaritApiError, TaritClient, type PtyConnection, type PtyOptions } from "./tarit.js";

/**
 * One object per sandbox VM: run commands, move files, checkpoint, fork, sleep.
 *
 *     const sbx = await Sandbox.create({ idleTimeoutSecs: 300, egress: ["registry.npmjs.org:443"] });
 *     await sbx.files.write("/work/app.js", "console.log('hi')", { parents: true });
 *     console.log((await sbx.run("node /work/app.js")).stdout);
 *     const clean = await sbx.checkpoint("clean");
 *     await sbx.rollback(clean);
 *     await sbx.delete();
 *
 * The server address and API key come from the options, or from `TARIT_URL` and
 * `TARIT_API_KEY` where a process environment exists.
 */

// The server gives up on a lifecycle request after TARIT_API_REQUEST_TIMEOUT_MS (180 s unless
// configured otherwise). Waiting a little longer lets its answer arrive instead of a client timeout.
const LIFECYCLE_TIMEOUT_MS = 190_000;
// Added to a command's own timeout: time to wake a hibernated VM and to carry the result back.
const COMMAND_GRACE_MS = 30_000;
const DEFAULT_COMMAND_TIMEOUT_MS = 30_000;
const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;
const EGRESS_UPDATE_ATTEMPTS = 4;
// The server waits at most 60 s on a long poll. Asking for less keeps each request well inside
// proxies' idle timeouts; a longer wait is made of several polls.
const PROCESS_POLL_MS = 30_000;

export interface SandboxConnectionOptions {
  /** Server address. `TARIT_URL` when omitted. */
  baseUrl?: string;
  /** Tenant API key. `TARIT_API_KEY` when omitted. */
  apiKey?: string;
  fetch?: typeof globalThis.fetch;
}

type Attachment = components["schemas"]["VmVolumeAttachmentRequest"];

export interface VolumeMount {
  volumeId: string;
  mode: Attachment["mode"];
  /** Omit to attach a raw block device. */
  mountPath?: string;
  /** Initialize an empty disk before mounting it. Requires read_write. */
  format?: Attachment["format"];
}

export interface CreateSandboxOptions extends SandboxConnectionOptions {
  memoryMib?: number;
  vcpus?: number;
  image?: string;
  /** Hibernate after this many seconds without use; the next call wakes it. */
  idleTimeoutSecs?: number;
  /** What the sandbox may reach: `"pypi.org:443"`, `"10.0.0.0/8"`, `"1.1.1.1:53/udp"`. Nothing, when omitted. */
  egress?: readonly string[];
  /** Names of secrets (see `Secrets`) the server adds to the sandbox's HTTPS requests to their hosts. */
  secrets?: readonly string[];
  /** The node's named exit its traffic leaves from; see `GET /v1/egress-exits`. */
  egressExit?: string;
  /** Variables for every command and shell in the sandbox. */
  env?: Record<string, string>;
  /** Labels `Sandbox.find` finds it by. */
  labels?: Record<string, string>;
  /** Record its commands, shells and file operations; see `recordings()`. */
  record?: boolean;
  /** Take a VM waiting in the node's warm pool, or reject with status 429 at once, having created nothing. */
  warmOnly?: boolean;
  id?: string;
  volumes?: readonly VolumeMount[];
  /** Further create fields sent as given. */
  options?: Record<string, unknown>;
}

export interface RunOptions {
  env?: Record<string, string>;
  cwd?: string;
  stdin?: string | Uint8Array;
  /** Time the command may run. 30 seconds when omitted. */
  timeoutMs?: number;
  uid?: number;
  gid?: number;
}

export interface SpawnOptions {
  env?: Record<string, string>;
  cwd?: string;
  /** Guest path the command's output is appended to. Discarded when omitted. */
  logPath?: string;
  uid?: number;
  gid?: number;
}

export interface CommandResult {
  /** Exit status, or 128 plus the signal number. `null` when the command timed out. */
  exitCode: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  durationMs: number;
  pid: number | null;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  /** Exited with status 0 within its timeout. */
  ok: boolean;
}

export type ProcessStatus = "running" | "exited" | "lost";

/** A background command the sandbox keeps a record of. */
export interface ProcessInfo {
  id: string;
  /** Process id in the guest. The command leads a process group with the same id. */
  pid: number;
  /** `lost`: the guest process that watched the command died without recording how it ended. */
  status: ProcessStatus;
  /** Exit status, or 128 plus the signal number. `null` until the command exits. */
  exitCode: number | null;
  startedAt: Date | null;
  endedAt: Date | null;
  command: string | null;
  argv: string[] | null;
  /** Bytes written to standard output so far, including bytes no longer kept. */
  stdoutBytes: number;
  stderrBytes: number;
  running: boolean;
}

/** Output of a background command from given byte offsets. */
export interface ProcessOutput {
  process: ProcessInfo;
  stdout: string;
  stderr: string;
  /** Where `stdout` starts: later than asked when those bytes were dropped (each stream keeps 1 MiB). */
  stdoutOffset: number;
  stdoutNextOffset: number;
  stderrOffset: number;
  stderrNextOffset: number;
  /** The command has ended and there is nothing more to read. */
  complete: boolean;
}

export interface ProcessOutputOptions {
  stdoutOffset?: number;
  stderrOffset?: number;
  /** Wait up to this long for more output or the end of the command. */
  waitMs?: number;
  maxBytes?: number;
}

export type ExecEvent =
  | { type: "start"; pid: number }
  | { type: "stdout"; data: string }
  | { type: "stderr"; data: string }
  | { type: "exit"; exitCode: number | null; timedOut: boolean; durationMs: number; ok: boolean };

export interface FileInfo {
  path: string;
  name: string;
  type: "file" | "dir" | "symlink" | "other";
  size: number;
  /** Permission bits in octal, such as `0644`. */
  mode: string;
  uid: number;
  gid: number;
  modifiedAt: string | null;
}

export interface WriteFileOptions {
  mode?: string;
  parents?: boolean;
  uid?: number;
  gid?: number;
}

/** A snapshot of a sandbox: memory, devices and disk at one instant. */
export interface Checkpoint {
  id: string;
  name?: string;
  parentId?: string;
  sourceVmId?: string;
  createdAt?: string;
  sizeBytes?: number;
  /** Space its files take on disk; `sizeBytes` is their length. Absent when not known. */
  allocatedBytes?: number;
  /** The sandbox currently descends from this checkpoint. */
  isHead: boolean;
}

export interface IdleStatus {
  /** Seconds without use before the sandbox is hibernated. `null`: never. */
  timeoutSecs: number | null;
  inUse: boolean;
  /** Seconds since the last use. `null` while in use or not running. */
  idleSecs: number | null;
}

export interface EgressRule {
  rule: string;
  kind: "address" | "domain";
  /** For a host name, the IPv4 addresses it opens right now. */
  addresses: string[];
  resolvedAt?: string;
  /** Why the last lookup of a host name failed. */
  error?: string;
}

export interface Egress {
  allowlist: string[];
  rules: EgressRule[];
  allowExisting: boolean;
  revision: number;
  /** Address rules installed on the host. Absent unless the sandbox is running. */
  applied?: string[];
  refreshIntervalSecs: number;
  holdSecs: number;
}

/** A stored secret, without its value. */
export interface SecretInfo {
  name: string;
  version: number;
  hosts: string[];
  header: string;
  format: string;
  createdAt: string;
  updatedAt: string;
}

export interface PutSecretOptions {
  /** The only host names the secret is sent to, over HTTPS. */
  hosts: readonly string[];
  /** The request header that carries it. `Authorization` when omitted. */
  header?: string;
  /** The header value with `{value}` for the secret. `Bearer {value}` for `Authorization`, else `{value}`. */
  format?: string;
}

/** A status a sandbox took. `cursor` orders events; pass it as `after` to read on. */
export interface VmEvent {
  cursor: number;
  type: string;
  vmId: string;
  status: string;
  previousStatus?: string;
  at: string;
}

export interface FollowEventsOptions extends SandboxConnectionOptions {
  /** Start after this cursor. Now, when omitted. */
  after?: number;
  vmId?: string;
}

/** One recorded command (`exec`), shell session (`pty`) or file operation (`file`). */
export interface Recording {
  id: string;
  kind: string;
  summary: string;
  startedAt: string;
  endedAt?: string;
  bytes: number;
  truncated: boolean;
}

export interface SandboxInfo {
  id: string;
  status: string;
  memoryMib: number;
  vcpus: number;
  createdAt: string;
  updatedAt: string;
  startupPath?: string;
  labels: Record<string, string>;
}

/** A command exited non-zero or ran out of time. `result` holds its output. */
export class CommandFailed extends Error {
  readonly command: string;
  readonly result: CommandResult;

  constructor(command: string, result: CommandResult) {
    const outcome = result.timedOut ? "timed out" : `exited with status ${result.exitCode}`;
    const tail = result.stderr.trim().slice(-512);
    super(`${JSON.stringify(command)} ${outcome}${tail ? `: ${tail}` : ""}`);
    this.name = "CommandFailed";
    this.command = command;
    this.result = result;
  }
}

type Json = Record<string, unknown>;

interface Connection {
  baseUrl: string;
  apiKey: string;
  fetch: typeof globalThis.fetch;
}

interface RequestOptions {
  query?: Record<string, string | number | boolean | undefined>;
  json?: unknown;
  body?: BodyInit;
  headers?: Record<string, string>;
  timeoutMs?: number;
  redirect?: RequestRedirect;
}

function connection(options: SandboxConnectionOptions): Connection {
  const env = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env ?? {};
  const baseUrl = options.baseUrl ?? env.TARIT_URL;
  const apiKey = options.apiKey ?? env.TARIT_API_KEY;
  if (!baseUrl) throw new TypeError("pass baseUrl or set TARIT_URL");
  if (!apiKey) throw new TypeError("pass apiKey or set TARIT_API_KEY");
  if (/[\r\n]/.test(apiKey)) throw new TypeError("apiKey must not contain CR or LF");
  return {
    baseUrl: baseUrl.replace(/\/$/, ""),
    apiKey,
    fetch: options.fetch ?? ((input, init) => globalThis.fetch(input, init)),
  };
}

async function send(link: Connection, method: string, path: string, options: RequestOptions = {}): Promise<Response> {
  const url = new URL(link.baseUrl + path);
  for (const [name, value] of Object.entries(options.query ?? {})) {
    if (value !== undefined) url.searchParams.set(name, String(value));
  }
  const headers: Record<string, string> = { "X-API-Key": link.apiKey, ...options.headers };
  const init: RequestInit = {
    method,
    headers,
    signal: AbortSignal.timeout(options.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS),
  };
  if (options.redirect !== undefined) init.redirect = options.redirect;
  if (options.json !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(options.json);
  } else if (options.body !== undefined) {
    init.body = options.body;
  }
  return link.fetch(url, init);
}

async function failure(operation: string, response: Response): Promise<TaritApiError> {
  const text = await response.text().catch(() => "");
  let detail: unknown = text;
  let message = text.slice(0, 1024) || "empty response";
  try {
    detail = JSON.parse(text);
    const reason = (detail as { error?: unknown } | null)?.error;
    if (typeof reason === "string") message = reason.slice(0, 1024);
  } catch {
    // Not JSON: the text is the message.
  }
  return new TaritApiError(operation, response.status, message, detail);
}

async function object(operation: string, response: Response, ...expected: number[]): Promise<Json> {
  if (!(expected.length ? expected : [200]).includes(response.status)) throw await failure(operation, response);
  const body: unknown = await response.json();
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    throw new TaritApiError(operation, response.status, "response is not a JSON object", body);
  }
  return body as Json;
}

async function empty(operation: string, response: Response, ...expected: number[]): Promise<void> {
  if (!(expected.length ? expected : [204]).includes(response.status)) throw await failure(operation, response);
  await response.body?.cancel().catch(() => undefined);
}

function text(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function integer(value: unknown): number | null {
  return typeof value === "number" ? value : null;
}

function info(body: Json): SandboxInfo {
  const startupPath = text(body.startup_path);
  return {
    id: String(body.id),
    status: String(body.status),
    memoryMib: Number(body.memory_mib),
    vcpus: Number(body.vcpus),
    createdAt: String(body.created_at),
    updatedAt: String(body.updated_at),
    ...(startupPath === undefined ? {} : { startupPath }),
    labels: (body.labels as Record<string, string> | undefined) ?? {},
  };
}

function base64(bytes: Uint8Array): string {
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary);
}

function execBody(command: string | readonly string[], options: RunOptions): Json {
  const body: Json = typeof command === "string" ? { command } : { argv: [...command] };
  if (options.env !== undefined && Object.keys(options.env).length > 0) body.env = options.env;
  if (options.cwd !== undefined) body.cwd = options.cwd;
  if (typeof options.stdin === "string") body.stdin = options.stdin;
  else if (options.stdin !== undefined) body.stdin_base64 = base64(options.stdin);
  if (options.timeoutMs !== undefined) {
    if (!Number.isFinite(options.timeoutMs) || options.timeoutMs <= 0) {
      throw new RangeError("timeoutMs must be finite and greater than zero");
    }
    body.timeout_ms = Math.max(1, Math.round(options.timeoutMs));
  }
  if (options.uid !== undefined) body.uid = options.uid;
  if (options.gid !== undefined) body.gid = options.gid;
  return body;
}

function commandResult(body: Json): CommandResult {
  const exitCode = integer(body.exit_code);
  const timedOut = body.timed_out === true;
  return {
    exitCode,
    stdout: text(body.stdout) ?? "",
    stderr: text(body.stderr) ?? "",
    timedOut,
    durationMs: integer(body.duration_ms) ?? 0,
    pid: integer(body.pid),
    stdoutTruncated: body.stdout_truncated === true,
    stderrTruncated: body.stderr_truncated === true,
    ok: exitCode === 0 && !timedOut,
  };
}

function execEvent(name: string, data: string): ExecEvent | undefined {
  let payload: Json;
  try {
    payload = JSON.parse(data) as Json;
  } catch {
    throw new TaritApiError("exec", 200, `malformed ${name} event`, data);
  }
  if (typeof payload !== "object" || payload === null) {
    throw new TaritApiError("exec", 200, `malformed ${name} event`, data);
  }
  switch (name) {
    case "start":
      return { type: "start", pid: Number(payload.pid) };
    case "stdout":
      return { type: "stdout", data: text(payload.data) ?? "" };
    case "stderr":
      return { type: "stderr", data: text(payload.data) ?? "" };
    case "exit": {
      const exitCode = integer(payload.exit_code);
      const timedOut = payload.timed_out === true;
      return {
        type: "exit",
        exitCode,
        timedOut,
        durationMs: integer(payload.duration_ms) ?? 0,
        ok: exitCode === 0 && !timedOut,
      };
    }
    case "error":
      throw new TaritApiError("exec", 200, text(payload.error) ?? "command failed", payload);
    default:
      return undefined;
  }
}

function time(value: unknown): Date | null {
  return typeof value === "string" ? new Date(value) : null;
}

function waitMs(ms: number): number {
  return Math.max(0, Math.min(Math.floor(ms), 60_000));
}

function processInfo(body: Json): ProcessInfo {
  const status = String(body.status) as ProcessStatus;
  return {
    id: String(body.exec_id),
    pid: Number(body.pid),
    status,
    exitCode: integer(body.exit_code),
    startedAt: time(body.started_at),
    endedAt: time(body.ended_at),
    command: text(body.command) ?? null,
    argv: Array.isArray(body.argv) ? body.argv.map(String) : null,
    stdoutBytes: Number(body.stdout_bytes ?? 0),
    stderrBytes: Number(body.stderr_bytes ?? 0),
    running: status === "running",
  };
}

function processOutput(body: Json): ProcessOutput {
  return {
    process: processInfo(body.exec as Json),
    stdout: text(body.stdout) ?? "",
    stderr: text(body.stderr) ?? "",
    stdoutOffset: Number(body.stdout_offset),
    stdoutNextOffset: Number(body.stdout_next_offset),
    stderrOffset: Number(body.stderr_offset),
    stderrNextOffset: Number(body.stderr_next_offset),
    complete: body.complete === true,
  };
}

/**
 * A background command started with {@link Sandbox.start}. The guest keeps the command's record, so
 * this handle works across a hibernation and wake, and {@link Sandbox.process} rebuilds one from `id`.
 */
export class Process {
  constructor(
    private readonly request: (method: string, suffix: string, options?: RequestOptions) => Promise<Response>,
    readonly id: string,
    public pid: number | null = null,
  ) {
    // The guest agent's grammar for a command id, checked before it goes into a URL path.
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(id)) {
      throw new TypeError(`bad process id ${JSON.stringify(id)}: use 1-64 letters, digits, '-' or '_'`);
    }
  }

  private send(method: string, suffix: string, options?: RequestOptions): Promise<Response> {
    return this.request(method, `/exec/${encodeURIComponent(this.id)}${suffix}`, options);
  }

  private async poll(wait: number): Promise<ProcessInfo> {
    const response = await this.send("GET", "", {
      query: { wait_ms: waitMs(wait) },
      timeoutMs: wait + COMMAND_GRACE_MS,
    });
    const found = processInfo(await object("get process", response));
    this.pid = found.pid;
    return found;
  }

  info(): Promise<ProcessInfo> {
    return this.poll(0);
  }

  /** Wait for the command to end and return its record. Rejects after `timeoutMs`. */
  async wait(timeoutMs?: number): Promise<ProcessInfo> {
    const deadline = timeoutMs === undefined ? undefined : Date.now() + timeoutMs;
    for (;;) {
      const left = deadline === undefined ? PROCESS_POLL_MS : Math.min(PROCESS_POLL_MS, deadline - Date.now());
      const found = await this.poll(Math.max(left, 0));
      if (!found.running) return found;
      if (deadline !== undefined && Date.now() >= deadline) {
        throw new Error(`process ${this.id} still running after ${timeoutMs} ms`);
      }
    }
  }

  /** Output from byte offsets. With `waitMs`, waits for more output or the end of the command. */
  async output(options: ProcessOutputOptions = {}): Promise<ProcessOutput> {
    const wait = options.waitMs ?? 0;
    const response = await this.send("GET", "/output", {
      query: {
        stdout_offset: options.stdoutOffset ?? 0,
        stderr_offset: options.stderrOffset ?? 0,
        wait_ms: waitMs(wait),
        max_bytes: options.maxBytes,
      },
      timeoutMs: wait + COMMAND_GRACE_MS,
    });
    return processOutput(await object("process output", response));
  }

  /** Yield output as it arrives, until the command has ended and all of it was read. */
  async *logs(
    offsets: { stdoutOffset?: number; stderrOffset?: number } = {},
  ): AsyncGenerator<{ type: "stdout" | "stderr"; data: string }, ProcessInfo, void> {
    let stdoutOffset = offsets.stdoutOffset ?? 0;
    let stderrOffset = offsets.stderrOffset ?? 0;
    for (;;) {
      const chunk = await this.output({ stdoutOffset, stderrOffset, waitMs: PROCESS_POLL_MS });
      if (chunk.stdout) yield { type: "stdout", data: chunk.stdout };
      if (chunk.stderr) yield { type: "stderr", data: chunk.stderr };
      stdoutOffset = chunk.stdoutNextOffset;
      stderrOffset = chunk.stderrNextOffset;
      if (chunk.complete) return chunk.process;
    }
  }

  /** Send a signal, by number or name such as `"TERM"`, to the command's process group. */
  async kill(signal: number | string = "KILL"): Promise<void> {
    await empty("kill process", await this.send("POST", "/kill", { json: { signal } }));
  }

  /** Kill the command if it runs, and forget it. */
  async remove(): Promise<void> {
    await empty("remove process", await this.send("DELETE", "", { timeoutMs: COMMAND_GRACE_MS }));
  }
}

function fileInfo(directory: string, body: Json, path?: string): FileInfo {
  const name = text(body.name) ?? "";
  const full = path ?? `${directory.replace(/\/+$/, "")}/${name}`;
  return {
    path: full,
    name: name || (full.replace(/\/+$/, "").split("/").pop() ?? ""),
    type: body.type as FileInfo["type"],
    size: Number(body.size),
    mode: String(body.mode),
    uid: Number(body.uid),
    gid: Number(body.gid),
    modifiedAt: text(body.modified_at) ?? null,
  };
}

function checkpointOf(body: Json, head?: string): Checkpoint {
  const id = String(body.snapshot_id);
  const name = text(body.name);
  const parentId = text(body.parent_snapshot_id);
  const sourceVmId = text(body.source_vm_id);
  const createdAt = text(body.created_at);
  const sizeBytes = integer(body.size_bytes);
  const allocatedBytes = integer(body.allocated_bytes);
  return {
    id,
    ...(name === undefined ? {} : { name }),
    ...(parentId === undefined ? {} : { parentId }),
    ...(sourceVmId === undefined ? {} : { sourceVmId }),
    ...(createdAt === undefined ? {} : { createdAt }),
    ...(sizeBytes === null ? {} : { sizeBytes }),
    ...(allocatedBytes === null ? {} : { allocatedBytes }),
    isHead: id === head,
  };
}

function snapshotId(checkpoint: Checkpoint | string): string {
  return typeof checkpoint === "string" ? checkpoint : checkpoint.id;
}

function idleStatus(body: Json): IdleStatus {
  return {
    timeoutSecs: integer(body.idle_timeout_secs),
    inUse: body.in_use === true,
    idleSecs: integer(body.idle_secs),
  };
}

function egressOf(body: Json): Egress {
  const rules = (Array.isArray(body.rules) ? (body.rules as Json[]) : []).map((item): EgressRule => {
    const resolvedAt = text(item.resolved_at);
    const error = text(item.error);
    return {
      rule: String(item.rule),
      kind: item.kind === "domain" ? "domain" : "address",
      addresses: Array.isArray(item.addresses) ? (item.addresses as string[]) : [],
      ...(resolvedAt === undefined ? {} : { resolvedAt }),
      ...(error === undefined ? {} : { error }),
    };
  });
  return {
    allowlist: rules.map((rule) => rule.rule),
    rules,
    allowExisting: body.allow_existing === true,
    revision: Number(body.revision),
    ...(Array.isArray(body.applied) ? { applied: body.applied as string[] } : {}),
    refreshIntervalSecs: integer(body.refresh_interval_secs) ?? 0,
    holdSecs: integer(body.hold_secs) ?? 0,
  };
}

/** Files inside one sandbox. Paths are absolute paths in the guest. */
export class SandboxFiles {
  constructor(private readonly request: (method: string, suffix: string, options?: RequestOptions) => Promise<Response>) {}

  async read(path: string, range: { offset?: number; length?: number } = {}): Promise<Uint8Array> {
    const response = await this.readStream(path, range);
    return new Uint8Array(await response.arrayBuffer());
  }

  async readText(path: string): Promise<string> {
    return new TextDecoder().decode(await this.read(path));
  }

  /** The file as a stream, for files too large to hold in memory. */
  async readStream(path: string, range: { offset?: number; length?: number } = {}): Promise<Response> {
    const response = await this.request("GET", "/files", {
      query: { path, offset: range.offset, length: range.length },
      timeoutMs: LIFECYCLE_TIMEOUT_MS,
    });
    if (response.status !== 200) throw await failure("read file", response);
    return response;
  }

  /** Replace a file atomically. Returns the number of bytes written. */
  async write(path: string, data: string | Uint8Array | Blob, options: WriteFileOptions = {}): Promise<number> {
    const response = await this.request("PUT", "/files", {
      query: {
        path,
        mode: options.mode,
        parents: options.parents ? true : undefined,
        uid: options.uid,
        gid: options.gid,
      },
      // A string is sent as UTF-8. The cast covers typed arrays over a shared buffer, which fetch accepts.
      body: data as BodyInit,
      headers: { "Content-Type": "application/octet-stream" },
      timeoutMs: LIFECYCLE_TIMEOUT_MS,
    });
    return Number((await object("write file", response)).bytes_written);
  }

  async list(path: string): Promise<FileInfo[]> {
    const body = await object("list directory", await this.request("GET", "/files/list", { query: { path } }));
    const directory = text(body.path) ?? path;
    return (body.entries as Json[]).map((entry) => fileInfo(directory, entry));
  }

  async stat(path: string): Promise<FileInfo> {
    const body = await object("stat file", await this.request("GET", "/files/stat", { query: { path } }));
    return fileInfo("", body, path);
  }

  async exists(path: string): Promise<boolean> {
    try {
      await this.stat(path);
      return true;
    } catch (error) {
      if (error instanceof TaritApiError && error.status === 404) return false;
      throw error;
    }
  }

  /** Creates missing parents and accepts an existing directory unless `parents` is false. */
  async mkdir(path: string, options: { parents?: boolean; mode?: string } = {}): Promise<void> {
    const json: Json = { path, parents: options.parents ?? true };
    if (options.mode !== undefined) json.mode = options.mode;
    await empty("make directory", await this.request("POST", "/files/mkdir", { json }));
  }

  async remove(path: string, options: { recursive?: boolean } = {}): Promise<void> {
    const query = { path, recursive: options.recursive ? true : undefined };
    await empty("remove file", await this.request("DELETE", "/files", { query }));
  }

  async move(from: string, to: string): Promise<void> {
    await empty("move file", await this.request("POST", "/files/move", { json: { from, to } }));
  }
}

/** A sandbox VM. Make one with `Sandbox.create`, `Sandbox.connect` or `Sandbox.restore`. */
export class Sandbox {
  readonly id: string;
  readonly files: SandboxFiles;
  private readonly link: Connection;
  private client: TaritClient | undefined;

  private constructor(id: string, link: Connection) {
    this.id = id;
    this.link = link;
    this.files = new SandboxFiles((method, suffix, options) => this.request(method, suffix, options));
  }

  /** Start a sandbox. */
  static async create(options: CreateSandboxOptions = {}): Promise<Sandbox> {
    const link = connection(options);
    const body: Json = { ...options.options };
    if (options.memoryMib !== undefined) body.memory_mib = options.memoryMib;
    if (options.vcpus !== undefined) body.vcpus = options.vcpus;
    if (options.image !== undefined) body.image = options.image;
    if (options.idleTimeoutSecs !== undefined) body.idle_timeout_secs = options.idleTimeoutSecs;
    if (options.egress !== undefined) body.egress = { allowlist: [...options.egress] };
    if (options.secrets !== undefined) body.secrets = [...options.secrets];
    if (options.egressExit !== undefined) body.egress_exit = options.egressExit;
    if (options.env !== undefined) body.env = { ...options.env };
    if (options.labels !== undefined) body.labels = { ...options.labels };
    if (options.record) body.record = true;
    if (options.warmOnly) body.warm_only = true;
    if (options.volumes !== undefined) {
      body.volumes = options.volumes.map(({ volumeId, mode, mountPath, format }) => ({
        volume_id: volumeId, mode, mount_path: mountPath, format,
      }));
    }
    if (options.id !== undefined) body.id = options.id;
    const response = await send(link, "POST", "/v1/vms", { json: body, timeoutMs: LIFECYCLE_TIMEOUT_MS });
    return new Sandbox(String((await object("create sandbox", response, 201, 200)).id), link);
  }

  /** The tenant's sandboxes that carry every one of `labels`; all of them without. */
  static async find(labels: Record<string, string> = {}, options: SandboxConnectionOptions = {}): Promise<SandboxInfo[]> {
    const link = connection(options);
    const url = new URLSearchParams(Object.entries(labels).map(([key, value]) => ["label", `${key}=${value}`]));
    const query = url.toString();
    const response = await send(link, "GET", query ? `/v1/vms?${query}` : "/v1/vms");
    if (response.status !== 200) throw await failure("find sandboxes", response);
    const body: unknown = await response.json();
    if (!Array.isArray(body)) throw new TaritApiError("find sandboxes", response.status, "response is not a JSON array", body);
    return body.map((item) => info(item as Json));
  }

  /** Attach to a sandbox that already exists. */
  static async connect(id: string, options: SandboxConnectionOptions = {}): Promise<Sandbox> {
    const sandbox = new Sandbox(id, connection(options));
    await sandbox.info();
    return sandbox;
  }

  /** Start a new sandbox from a checkpoint. The checkpoint's source is not touched. */
  static async restore(
    checkpoint: Checkpoint | string,
    options: SandboxConnectionOptions & { id?: string } = {},
  ): Promise<Sandbox> {
    const link = connection(options);
    const body: Json = { snapshot_id: snapshotId(checkpoint) };
    if (options.id !== undefined) body.id = options.id;
    const response = await send(link, "POST", "/v1/restore", { json: body, timeoutMs: LIFECYCLE_TIMEOUT_MS });
    return new Sandbox(String((await object("restore sandbox", response, 201, 200)).id), link);
  }

  private request(method: string, suffix: string, options?: RequestOptions): Promise<Response> {
    return send(this.link, method, `/v1/vms/${encodeURIComponent(this.id)}${suffix}`, options);
  }

  private async lifecycle(operation: string, suffix: string, json: unknown = undefined): Promise<Json> {
    const response = await this.request("POST", suffix, {
      ...(json === undefined ? {} : { json }),
      timeoutMs: LIFECYCLE_TIMEOUT_MS,
    });
    return object(operation, response, 200, 201);
  }

  /**
   * Run a command and wait for it. A string runs under `sh -c`; an array is an exact argument
   * vector. A command that fails still resolves: read `ok`, `exitCode` and `timedOut`, or pass
   * `check: true` to reject with `CommandFailed` instead.
   */
  async run(command: string | readonly string[], options: RunOptions & { check?: boolean } = {}): Promise<CommandResult> {
    const response = await this.request("POST", "/exec", {
      json: execBody(command, options),
      timeoutMs: (options.timeoutMs ?? DEFAULT_COMMAND_TIMEOUT_MS) + COMMAND_GRACE_MS,
    });
    const result = commandResult(await object("exec", response));
    if (options.check && !result.ok) {
      throw new CommandFailed(typeof command === "string" ? command : command.join(" "), result);
    }
    return result;
  }

  /**
   * Run a command and yield its output as it is produced: one `start`, then `stdout` and
   * `stderr` chunks, then one `exit`. Leaving the loop early kills the command.
   */
  async *stream(command: string | readonly string[], options: RunOptions = {}): AsyncGenerator<ExecEvent, void, void> {
    const response = await this.request("POST", "/exec", {
      json: { ...execBody(command, options), stream: true },
      headers: { Accept: "text/event-stream" },
      timeoutMs: (options.timeoutMs ?? DEFAULT_COMMAND_TIMEOUT_MS) + COMMAND_GRACE_MS,
    });
    if (response.status !== 200) throw await failure("exec", response);
    if (response.body === null) throw new TaritApiError("exec", 200, "the event stream has no body", undefined);
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let pending = "";
    let name = "";
    let data: string[] = [];
    try {
      for (;;) {
        const chunk = await reader.read();
        pending += chunk.done ? decoder.decode() : decoder.decode(chunk.value, { stream: true });
        const lines = pending.split(/\r\n|\n|\r/);
        pending = chunk.done ? "" : (lines.pop() ?? "");
        for (const line of lines) {
          if (line.startsWith(":")) continue;
          if (line !== "") {
            const colon = line.indexOf(":");
            const field = colon === -1 ? line : line.slice(0, colon);
            const value = colon === -1 ? "" : line.slice(colon + 1).replace(/^ /, "");
            if (field === "event") name = value;
            else if (field === "data") data.push(value);
            continue;
          }
          if (name === "") {
            data = [];
            continue;
          }
          const event = execEvent(name, data.join("\n"));
          name = "";
          data = [];
          if (event === undefined) continue;
          yield event;
          if (event.type === "exit") return;
        }
        if (chunk.done) break;
      }
    } finally {
      await reader.cancel().catch(() => undefined);
    }
    throw new TaritApiError("exec", 200, "the event stream ended before the command exited", undefined);
  }

  /**
   * Start a command in the background and return a handle to wait for it, read its output or kill it.
   * The guest keeps its exit code and the newest 1 MiB of each output stream. `logPath` also appends
   * the output to that file in the guest.
   */
  async start(command: string | readonly string[], options: SpawnOptions = {}): Promise<Process> {
    const { logPath, ...rest } = options;
    const json: Json = { ...execBody(command, rest), background: true };
    if (logPath !== undefined) json.log_path = logPath;
    const response = await this.request("POST", "/exec", { json, timeoutMs: COMMAND_GRACE_MS });
    const body = await object("exec", response);
    const pid = integer(body.pid);
    const execId = text(body.exec_id);
    if (pid === null) throw new TaritApiError("exec", 200, "the server did not report a process id", undefined);
    if (execId === undefined) {
      throw new TaritApiError(
        "exec",
        200,
        `the command started as pid ${pid}, but this sandbox's guest agent cannot track commands; ` +
          "use an image built with the current agent",
        body,
      );
    }
    return new Process((method, suffix, opts) => this.request(method, suffix, opts), execId, pid);
  }

  /** A handle to a background command started earlier, by its id. */
  process(id: string): Process {
    return new Process((method, suffix, opts) => this.request(method, suffix, opts), id);
  }

  /** Every background command the guest keeps a record of, oldest first. */
  async processes(): Promise<ProcessInfo[]> {
    const body = await object("list processes", await this.request("GET", "/exec"));
    return Array.isArray(body.commands) ? body.commands.map((item) => processInfo(item as Json)) : [];
  }

  /**
   * Start a long-lived command and return its process id without waiting for it. Its output is
   * appended to `logPath`; {@link Sandbox.start} also returns a handle to its exit code and output.
   */
  async spawn(command: string | readonly string[], options: SpawnOptions = {}): Promise<number> {
    const { logPath, ...rest } = options;
    const json: Json = { ...execBody(command, rest), background: true };
    if (logPath !== undefined) json.log_path = logPath;
    const response = await this.request("POST", "/exec", { json, timeoutMs: COMMAND_GRACE_MS });
    const result = commandResult(await object("exec", response));
    if (result.pid === null) throw new TaritApiError("exec", 200, "the server did not report a process id", undefined);
    return result.pid;
  }

  /** Open an interactive terminal. */
  async pty(options: PtyOptions = {}): Promise<PtyConnection> {
    this.client ??= new TaritClient({ baseUrl: this.link.baseUrl, apiKey: this.link.apiKey, fetch: this.link.fetch });
    return this.client.openPty(this.id, options);
  }

  async info(): Promise<SandboxInfo> {
    return info(await object("get sandbox", await this.request("GET", "")));
  }

  /** Write the sandbox to disk and free its memory and CPU. The next call wakes it. */
  async hibernate(): Promise<SandboxInfo> {
    return info(await this.lifecycle("hibernate sandbox", "/hibernate"));
  }

  /** Wake a hibernated sandbox, or continue a paused one. */
  async resume(): Promise<SandboxInfo> {
    return info(await this.lifecycle("resume sandbox", "/resume"));
  }

  /** Stop the vCPUs and keep memory resident. */
  async pause(): Promise<SandboxInfo> {
    return info(await this.lifecycle("pause sandbox", "/pause"));
  }

  async idle(): Promise<IdleStatus> {
    return idleStatus(await object("get idle policy", await this.request("GET", "/idle-policy")));
  }

  /** Hibernate after this many seconds without use. `null` turns it off. */
  async setIdleTimeout(seconds: number | null): Promise<IdleStatus> {
    const response = await this.request("PUT", "/idle-policy", { json: { idle_timeout_secs: seconds } });
    return idleStatus(await object("set idle policy", response));
  }

  /** Snapshot the running sandbox. The new checkpoint becomes its head. */
  async checkpoint(name?: string): Promise<Checkpoint> {
    const body = await this.lifecycle("checkpoint sandbox", "/snapshot", name === undefined ? {} : { name });
    return checkpointOf({ source_vm_id: this.id, ...body });
  }

  /** Every checkpoint this sandbox can be rolled back to, newest first. */
  async checkpoints(): Promise<Checkpoint[]> {
    const body = await object("list checkpoints", await this.request("GET", "/snapshots"));
    const head = text(body.head_snapshot_id);
    return (Array.isArray(body.snapshots) ? (body.snapshots as Json[]) : []).map((item) => checkpointOf(item, head));
  }

  /** The checkpoint this sandbox currently descends from. */
  async head(): Promise<Checkpoint | undefined> {
    return (await this.checkpoints()).find((item) => item.isHead);
  }

  /**
   * Put this sandbox back to a checkpoint, in place. Its id and address are kept; everything
   * since the checkpoint is lost, running commands included.
   */
  async rollback(checkpoint: Checkpoint | string): Promise<SandboxInfo> {
    return info(await this.lifecycle("roll back sandbox", "/rollback", { snapshot_id: snapshotId(checkpoint) }));
  }

  /**
   * Delete a checkpoint and its files. One that is already gone is not an error. Checkpoints
   * are kept until deleted; the server refuses one that a hibernated sandbox would wake from
   * or that a branch points at.
   */
  async deleteCheckpoint(checkpoint: Checkpoint | string): Promise<void> {
    const path = `/v1/snapshots/${encodeURIComponent(snapshotId(checkpoint))}`;
    const response = await send(this.link, "DELETE", path, { timeoutMs: LIFECYCLE_TIMEOUT_MS });
    await empty("delete checkpoint", response, 204, 404);
  }

  /** Start a copy of this sandbox as it is now: memory, processes and disk. */
  async fork(): Promise<Sandbox> {
    const [child] = await this.forkMany(1);
    if (child === undefined) throw new TaritApiError("fork sandbox", 200, "the server returned no child", undefined);
    return child;
  }

  /**
   * Start `count` copies from one capture of this sandbox: all of them or none. With
   * `keepCheckpoint` the capture stays as a checkpoint and becomes the head of this sandbox
   * and of every copy, so any of them can be rolled back to the fork point.
   */
  async forkMany(count: number, options: { keepCheckpoint?: boolean } = {}): Promise<Sandbox[]> {
    if (!Number.isInteger(count) || count < 1) throw new RangeError("count must be an integer of at least 1");
    const json: Json = {};
    if (count !== 1) json.count = count;
    if (options.keepCheckpoint) json.keep_snapshot = true;
    const body = await this.lifecycle("fork sandbox", "/fork", json);
    // A server from before `count` existed returns only `vm`.
    const children = Array.isArray(body.vms) && body.vms.length > 0 ? (body.vms as Json[]) : [body.vm as Json];
    return children.map((child) => new Sandbox(String(child.id), this.link));
  }

  /** The egress policy, with what each host name resolves to right now. */
  async egress(): Promise<Egress> {
    return egressOf(await object("get egress policy", await this.request("GET", "/egress-policy/resolved")));
  }

  /** Replace what the sandbox may reach. An empty list closes it off. */
  async setEgress(allow: readonly string[], options: { allowExisting?: boolean } = {}): Promise<Egress> {
    for (let attempt = 0; attempt < EGRESS_UPDATE_ATTEMPTS; attempt += 1) {
      const current = await object("get egress policy", await this.request("GET", "/egress-policy"));
      const response = await this.request("PUT", "/egress-policy", {
        json: {
          expected_revision: current.revision,
          allowlist: [...allow],
          allow_existing: options.allowExisting ?? false,
        },
        timeoutMs: LIFECYCLE_TIMEOUT_MS,
      });
      // 409 with a changed revision means someone else updated the policy in between.
      if (response.status !== 409 || attempt === EGRESS_UPDATE_ATTEMPTS - 1) {
        await object("set egress policy", response);
        break;
      }
      await response.body?.cancel().catch(() => undefined);
    }
    return this.egress();
  }

  /** Record what is done in the sandbox from now on, or stop. `ptyInput` also records what is typed into shells. */
  async setRecording(enabled: boolean, options: { ptyInput?: boolean } = {}): Promise<void> {
    const json = { enabled, pty_input: options.ptyInput ?? false };
    await object("set recording", await this.request("PUT", "/recording", { json }));
  }

  /** Recordings of commands, shells and file operations, newest first. */
  async recordings(options: { kind?: "exec" | "pty" | "file" } = {}): Promise<Recording[]> {
    const body = await object("list recordings", await this.request("GET", "/recordings", { query: { kind: options.kind } }));
    return (Array.isArray(body.recordings) ? (body.recordings as Json[]) : []).map((item) => ({
      id: String(item.id),
      kind: String(item.kind),
      summary: String(item.summary),
      startedAt: String(item.started_at),
      ...(text(item.ended_at) === undefined ? {} : { endedAt: String(item.ended_at) }),
      bytes: Number(item.bytes),
      truncated: Boolean(item.truncated),
    }));
  }

  /** A recording's content: NDJSON for a command, asciicast v2 for a shell, JSON for a file operation. */
  async recording(recording: Recording | string): Promise<Uint8Array> {
    const id = typeof recording === "string" ? recording : recording.id;
    const response = await this.request("GET", `/recordings/${encodeURIComponent(id)}`);
    if (response.status !== 200) throw await failure("read recording", response);
    return new Uint8Array(await response.arrayBuffer());
  }

  /** Names of the secrets the server adds to this sandbox's HTTPS requests. */
  async secrets(): Promise<string[]> {
    return names(await object("get secrets", await this.request("GET", "/secrets")));
  }

  /** Replace the bound secrets. An empty list removes them. Resolves once they work. */
  async setSecrets(secrets: readonly string[]): Promise<string[]> {
    const response = await this.request("PUT", "/secrets", {
      json: { secrets: [...secrets] },
      timeoutMs: LIFECYCLE_TIMEOUT_MS,
    });
    return names(await object("set secrets", response));
  }

  /** The named exit the sandbox's traffic leaves from; `null` for the node's default. */
  async egressExit(): Promise<string | null> {
    const body = await object("get egress exit", await this.request("GET", "/egress-exit"));
    return typeof body.exit === "string" ? body.exit : null;
  }

  /** Send new connections from another exit; `null` for the node's default. */
  async setEgressExit(exit: string | null): Promise<void> {
    await object("set egress exit", await this.request("PUT", "/egress-exit", { json: { exit } }));
  }

  /** This sandbox's statuses as it takes them; see `followEvents`. */
  events(options: { after?: number } = {}): AsyncGenerator<VmEvent> {
    return followLink(this.link, options.after, this.id);
  }

  /** Variables given to every command and shell in the sandbox. */
  async env(): Promise<Record<string, string>> {
    return (await object("get env", await this.request("GET", "/env"))).env as Record<string, string>;
  }

  /** Replace them. Commands and shells started afterwards get the new ones; `{}` removes them. */
  async setEnv(env: Record<string, string>): Promise<Record<string, string>> {
    const response = await this.request("PUT", "/env", { json: { env } });
    return (await object("set env", response)).env as Record<string, string>;
  }

  async labels(): Promise<Record<string, string>> {
    return (await object("get labels", await this.request("GET", "/labels"))).labels as Record<string, string>;
  }

  /** Replace the labels `Sandbox.find` finds the sandbox by. `{}` removes them. */
  async setLabels(labels: Record<string, string>): Promise<Record<string, string>> {
    const response = await this.request("PUT", "/labels", { json: { labels } });
    return (await object("set labels", response)).labels as Record<string, string>;
  }

  /**
   * Stop and remove the sandbox. A sandbox that is already gone is not an error.
   * With `checkpoint` it is checkpointed first, and the checkpoint is returned for `Sandbox.restore`.
   */
  async delete(options: { checkpoint?: boolean } = {}): Promise<Checkpoint | undefined> {
    const response = await this.request("DELETE", "", {
      timeoutMs: LIFECYCLE_TIMEOUT_MS,
      ...(options.checkpoint ? { query: { checkpoint: true } } : {}),
    });
    if (response.status === 200) {
      const checkpoint = (await object("delete sandbox", response)).checkpoint as Json;
      return {
        id: String(checkpoint.snapshot_id),
        ...(text(checkpoint.name) === undefined ? {} : { name: String(checkpoint.name) }),
        ...(text(checkpoint.parent_snapshot_id) === undefined ? {} : { parentId: String(checkpoint.parent_snapshot_id) }),
        sourceVmId: this.id,
        isHead: false,
      };
    }
    await empty("delete sandbox", response, 204, 404);
    return undefined;
  }
}

type Volume = components["schemas"]["Volume"];

export interface CreateVolumeOptions {
  /** Make the copy read-only. Clone it before booting. */
  snapshot?: boolean;
  /** Required for a blank disk. Copies default to the source size. */
  sizeBytes?: number;
  /** Boot disk from a registered image or "@default". */
  sourceImage?: string;
  /** With sourceVolumeId, checkpoint an attached disk of this paused VM. */
  sourceVmId?: string;
  provider?: Volume["provider"];
  /** Use the same id when retrying a create. */
  id?: string;
  /** Clone a disk of the same size and provider. */
  sourceVolumeId?: string;
}

export interface VolumeInfo {
  id: string;
  name: string;
  provider: Volume["provider"];
  revision: number;
  status: Volume["status"];
  sizeBytes: number;
  capabilities: Volume["capabilities"];
}

function volumeInfo(body: Volume): VolumeInfo {
  return {
    id: body.id,
    name: body.name,
    provider: body.provider,
    revision: body.revision,
    status: body.status,
    sizeBytes: body.size_bytes,
    capabilities: body.capabilities,
  };
}

/** The 32 hex digits of a UUID in any spelling the server parses as one
 * (hyphenated, 32 digits, `{hyphenated}`, `urn:uuid:hyphenated`). */
function uuidDigits(value: string): string | undefined {
  const hyphenated = "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}";
  const match = new RegExp(`^(?:([0-9a-fA-F]{32})|(${hyphenated})|\\{(${hyphenated})\\}|urn:uuid:(${hyphenated}))$`).exec(value);
  const digits = match?.slice(1).find((group) => group !== undefined);
  return digits?.replaceAll("-", "").toLowerCase();
}

function volumePath(id: string): string {
  if (!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(id)) {
    throw new TypeError("expected a volume UUID");
  }
  return `/v1/volumes/${id}`;
}

/** Manage persistent disks independently of the sandboxes that attach them. */
export class Volumes {
  private readonly link: Connection;

  constructor(options: SandboxConnectionOptions = {}) {
    this.link = connection(options);
  }

  async create(name: string, options: CreateVolumeOptions): Promise<VolumeInfo> {
    const id = options.id === undefined ? undefined : uuidDigits(options.id);
    if (id !== undefined && id === uuidDigits(options.sourceVolumeId ?? "")) {
      throw new TypeError("a clone needs an id other than its source's");
    }
    const response = await send(this.link, "POST", "/v1/volumes", {
      json: {
        name,
        size_bytes: options.sizeBytes,
        provider: options.provider,
        id: options.id,
        source_volume_id: options.sourceVolumeId,
        source_image: options.sourceImage,
        source_vm_id: options.sourceVmId,
        snapshot: options.snapshot,
      },
      timeoutMs: LIFECYCLE_TIMEOUT_MS,
    });
    return volumeInfo((await object("create volume", response, 201, 200)) as Volume);
  }

  /** Replace a detached disk from a detached checkpoint, keeping the destination ID. */
  async rollback(id: string, options: { sourceVolumeId: string; expectedRevision: number }): Promise<VolumeInfo> {
    const response = await send(this.link, "POST", `${volumePath(id)}/rollback`, {
      json: { source_volume_id: options.sourceVolumeId, expected_revision: options.expectedRevision },
      timeoutMs: LIFECYCLE_TIMEOUT_MS,
    });
    return volumeInfo((await object("roll back volume", response)) as Volume);
  }

  async get(id: string): Promise<VolumeInfo> {
    const response = await send(this.link, "GET", volumePath(id));
    return volumeInfo((await object("get volume", response)) as Volume);
  }

  async list(): Promise<VolumeInfo[]> {
    const response = await send(this.link, "GET", "/v1/volumes");
    if (response.status !== 200) throw await failure("list volumes", response);
    const body: unknown = await response.json();
    if (!Array.isArray(body)) throw new TaritApiError("list volumes", 200, "response is not a JSON array", body);
    return body.map(volumeInfo);
  }

  /** Delete a detached disk and its data. A missing disk is already gone. */
  async delete(id: string): Promise<void> {
    const response = await send(this.link, "DELETE", volumePath(id), { timeoutMs: LIFECYCLE_TIMEOUT_MS });
    await empty("delete volume", response, 204, 404);
  }
}

/**
 * The tenant's secrets for the egress proxy. Values are write-only.
 *
 *     await new Secrets().put("openai", key, { hosts: ["api.openai.com"] });
 *     const sbx = await Sandbox.create({ secrets: ["openai"], egress: ["api.openai.com:443"] });
 */
export class Secrets {
  private readonly link: Connection;

  constructor(options: SandboxConnectionOptions = {}) {
    this.link = connection(options);
  }

  /** Store or replace a secret. */
  async put(name: string, value: string, options: PutSecretOptions): Promise<SecretInfo> {
    const body: Json = { value, hosts: [...options.hosts] };
    if (options.header !== undefined) body.header = options.header;
    if (options.format !== undefined) body.format = options.format;
    // A redirect would replay the plaintext value to wherever it points.
    const response = await send(this.link, "PUT", secretPath(name), { json: body, redirect: "error" });
    return secretOf(await object("put secret", response));
  }

  async get(name: string): Promise<SecretInfo> {
    return secretOf(await object("get secret", await send(this.link, "GET", secretPath(name))));
  }

  async list(): Promise<SecretInfo[]> {
    const body = await object("list secrets", await send(this.link, "GET", "/v1/secrets"));
    return Array.isArray(body.secrets) ? body.secrets.map((item) => secretOf(item as Json)) : [];
  }

  /** Delete a secret. Sandboxes bound to it stop receiving it. A missing secret is not an error. */
  async delete(name: string): Promise<void> {
    await empty("delete secret", await send(this.link, "DELETE", secretPath(name)), 204, 404);
  }
}

function secretPath(name: string): string {
  // The server's grammar for a secret name.
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(name)) {
    throw new TypeError(`bad secret name ${JSON.stringify(name)}: use 1-64 letters, digits, '_', '-' or '.', starting with a letter or digit`);
  }
  return `/v1/secrets/${encodeURIComponent(name)}`;
}

function secretOf(body: Json): SecretInfo {
  return {
    name: String(body.name),
    version: Number(body.version),
    hosts: Array.isArray(body.hosts) ? body.hosts.map(String) : [],
    header: String(body.header),
    format: String(body.format),
    createdAt: String(body.created_at),
    updatedAt: String(body.updated_at),
  };
}

function names(body: Json): string[] {
  return Array.isArray(body.secrets) ? body.secrets.map(String) : [];
}

const EVENT_WAIT_SECS = 25;

/** Events were dropped by retention before they were read: rebuild state, then follow on from `after`. */
export class EventsTruncated extends Error {
  readonly after: number;

  constructor(after: number) {
    super(`events were dropped by retention; rebuild state, then follow from cursor ${after}`);
    this.name = "EventsTruncated";
    this.after = after;
  }
}

/**
 * The statuses the tenant's sandboxes take, in order, until the caller stops.
 * Keep the last `cursor` to resume without missing anything. Throws `EventsTruncated` if
 * events were dropped by retention before they were read.
 */
export function followEvents(options: FollowEventsOptions = {}): AsyncGenerator<VmEvent> {
  return followLink(connection(options), options.after, options.vmId);
}

async function* followLink(link: Connection, start: number | undefined, vmId: string | undefined): AsyncGenerator<VmEvent> {
  let after = start;
  let node: string | undefined;
  for (;;) {
    const response = await send(link, "GET", "/v1/events", {
      query: { after, vm_id: vmId, wait_secs: EVENT_WAIT_SECS, node },
      timeoutMs: (EVENT_WAIT_SECS + 30) * 1000,
    });
    const body = await object("read events", response);
    const items = Array.isArray(body.events) ? (body.events as Json[]) : [];
    if (body.truncated === true) {
      throw new EventsTruncated(items.length > 0 ? Number(items[0]?.cursor) - 1 : Number(body.cursor));
    }
    after = Number(body.cursor);
    node = text(body.node);
    for (const item of items) {
      const event: VmEvent = {
        cursor: Number(item.cursor),
        type: String(item.type),
        vmId: String(item.vm_id),
        status: String(item.status),
        at: String(item.at),
      };
      const previous = text(item.previous_status);
      if (previous !== undefined) event.previousStatus = previous;
      yield event;
    }
  }
}
