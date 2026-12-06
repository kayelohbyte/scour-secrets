/**
 * Minimal MCP stdio client.
 *
 * Spawns `scour-secrets mcp` as a subprocess, performs the JSON-RPC handshake
 * (initialize → notifications/initialized), and exposes send/notify for the
 * end-to-end suite (test-direct.ts).
 */

const enc = new TextEncoder();
let idCounter = 1;

function nextId(): number {
  return idCounter++;
}

function ser(msg: unknown): Uint8Array {
  return enc.encode(JSON.stringify(msg) + "\n");
}

export class McpSession {
  private child: Deno.ChildProcess;
  private writer: WritableStreamDefaultWriter<Uint8Array>;
  private reader: ReadableStreamDefaultReader<string>;
  private pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: unknown) => void }>();
  private closed = false;

  constructor(child: Deno.ChildProcess) {
    this.child = child;
    this.writer = child.stdin.getWriter();
    let pending = "";
    const lineStream = child.stdout
      .pipeThrough(new TextDecoderStream())
      .pipeThrough(new TransformStream<string, string>({
        transform(chunk, ctrl) {
          // Buffer partial lines: a JSON-RPC response larger than one pipe
          // chunk arrives split, and each fragment would fail to parse.
          pending += chunk;
          const lines = pending.split("\n");
          pending = lines.pop()!;
          for (const l of lines) if (l.trim()) ctrl.enqueue(l.trim());
        },
        flush(ctrl) {
          if (pending.trim()) ctrl.enqueue(pending.trim());
        },
      }));
    this.reader = lineStream.getReader();
    this.startReadLoop();
  }

  private async startReadLoop() {
    while (!this.closed) {
      let r: ReadableStreamReadResult<string>;
      try { r = await this.reader.read(); } catch { break; }
      if (r.done) break;
      try {
        const msg = JSON.parse(r.value) as { id?: number; result?: unknown; error?: unknown };
        if (msg.id !== undefined) {
          const p = this.pending.get(msg.id);
          if (p) {
            this.pending.delete(msg.id);
            if (msg.error) p.reject(msg.error); else p.resolve(msg.result);
          }
        }
      } catch { /* skip */ }
    }
  }

  async send(method: string, params?: unknown): Promise<unknown> {
    const id = nextId();
    const promise = new Promise((resolve, reject) => { this.pending.set(id, { resolve, reject }); });
    await this.writer.write(ser({ jsonrpc: "2.0", id, method, params }));
    return promise;
  }

  async notify(method: string, params?: unknown) {
    await this.writer.write(ser({ jsonrpc: "2.0", method, params }));
  }

  async close() {
    this.closed = true;
    try { await this.writer.close(); } catch { /* */ }
    try { this.child.kill("SIGTERM"); } catch { /* */ }
    await this.child.status;
  }
}

export interface StdioOptions {
  /** Path to the `scour-secrets` binary. */
  serverPath: string;
  /** Server arguments (["mcp"] for `scour-secrets mcp`). */
  serverArgs: string[];
  /** Extra environment variables for the server process. */
  env?: Record<string, string>;
  /** Working directory for the server process (relative output paths resolve here). */
  cwd?: string;
}

/** Spawn the server over stdio and complete the MCP handshake. */
export async function startStdioSession(opts: StdioOptions): Promise<McpSession> {
  const child = new Deno.Command(opts.serverPath, {
    args: opts.serverArgs,
    cwd: opts.cwd,
    stdin: "piped",
    stdout: "piped",
    stderr: "null",
    env: {
      ...Deno.env.toObject(),
      SCOUR_SECRETS_LOG: "error",
      ...(opts.env ?? {}),
    },
  }).spawn();

  const session = new McpSession(child);
  await session.send("initialize", {
    protocolVersion: "2024-11-05",
    capabilities: {},
    clientInfo: { name: "mcp-client", version: "1.0" },
  });
  await session.notify("notifications/initialized");
  return session;
}
