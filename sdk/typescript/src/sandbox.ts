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

export interface SandboxConnectionOptions {
  /** Server address. `TARIT_URL` when omitted. */
  baseUrl?: string;
  /** Tenant API key. `TARIT_API_KEY` when omitted. */
  apiKey?: string;
  fetch?: typeof globalThis.fetch;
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
  id?: string;
  /** Further create fields, such as `volumes`, sent as given. */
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

export interface SandboxInfo {
  id: string;
  status: string;
  memoryMib: number;
  vcpus: number;
  createdAt: string;
  updatedAt: string;
  startupPath?: string;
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
  return {
    id,
    ...(name === undefined ? {} : { name }),
    ...(parentId === undefined ? {} : { parentId }),
    ...(sourceVmId === undefined ? {} : { sourceVmId }),
    ...(createdAt === undefined ? {} : { createdAt }),
    ...(sizeBytes === null ? {} : { sizeBytes }),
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
    if (options.id !== undefined) body.id = options.id;
    const response = await send(link, "POST", "/v1/vms", { json: body, timeoutMs: LIFECYCLE_TIMEOUT_MS });
    return new Sandbox(String((await object("create sandbox", response, 201, 200)).id), link);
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

  /** Start a long-lived command and return its process id without waiting for it. */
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

  /** Stop and remove the sandbox. A sandbox that is already gone is not an error. */
  async delete(): Promise<void> {
    await empty("delete sandbox", await this.request("DELETE", "", { timeoutMs: LIFECYCLE_TIMEOUT_MS }), 204, 404);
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
