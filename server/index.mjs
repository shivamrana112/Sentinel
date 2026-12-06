// Sentinel API bridge.
//
// A deliberately thin layer: it keeps ONE long-lived C++ engine process
// (engine/build/sentinel_engine) and forwards each HTTP request to it as a
// line of JSON over stdin, returning the engine's reply. All state, data
// structures and algorithms live in the C++ engine; this file adds only HTTP,
// static file serving and process supervision. No npm dependencies.
//
//   POST /api/<command>   body = JSON args   -> { ok, result | error, micros }
//   GET  /api/<command>?a=b                  -> same, args from the query string
//   GET  /api/health
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { extname, join, normalize, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createInterface } from 'node:readline';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || '127.0.0.1';
const EXE = process.platform === 'win32' ? 'sentinel_engine.exe' : 'sentinel_engine';
const ENGINE_PATH = process.env.SENTINEL_ENGINE || join(ROOT, 'engine', 'build', EXE);
const STATIC_DIR = join(ROOT, 'web', 'dist');
const REQUEST_TIMEOUT_MS = 30_000;

// Commands the HTTP layer will forward. Anything else is rejected before it
// reaches the engine.
const COMMANDS = new Set([
  'ping', 'scenarios', 'loadScenario', 'topology', 'device', 'lookup', 'search', 'addDevice',
  'removeDevice', 'addConnection', 'removeConnection', 'setConnectionEnabled', 'updateDevice',
  'setCompromised', 'investigate', 'traverse', 'comparePaths', 'reachers', 'blastRadius',
  'vulnerabilities', 'chokePoints', 'riskIndex', 'explain', 'ask', 'intervene', 'undo', 'simulator',
  'setBaseline', 'events', 'report', 'overview', 'labHash', 'labAvl', 'labHeap', 'labTrie',
  'labMatrix', 'benchmark', 'complexity',
]);

// ------------------------------------------------------------ engine process
class EngineProcess {
  constructor(path) {
    this.path = path;
    this.nextId = 1;
    this.pending = new Map();
    this.ready = null;
    this.restarts = 0;
    this.start();
  }

  start() {
    if (!existsSync(this.path)) {
      this.ready = Promise.reject(new Error(`Engine binary not found at ${this.path}. Build it with: python engine/build.py`));
      this.ready.catch(() => {});
      return;
    }
    this.proc = spawn(this.path, [], { stdio: ['pipe', 'pipe', 'inherit'] });
    const lines = createInterface({ input: this.proc.stdout });
    let resolveReady;
    let rejectReady;
    this.ready = new Promise((res, rej) => { resolveReady = res; rejectReady = rej; });
    this.ready.catch(() => {});
    lines.on('line', (line) => {
      let msg;
      try { msg = JSON.parse(line); } catch { console.error('[engine] unparseable line:', line.slice(0, 200)); return; }
      if (msg.ready) { resolveReady(msg); return; }
      const p = this.pending.get(msg.id);
      if (!p) return;
      this.pending.delete(msg.id);
      clearTimeout(p.timer);
      p.resolve(msg);
    });
    this.proc.on('error', (err) => rejectReady(err));
    this.proc.on('exit', (code) => {
      console.error(`[engine] exited with code ${code}`);
      for (const p of this.pending.values()) {
        clearTimeout(p.timer);
        p.resolve({ ok: false, error: 'The analysis engine stopped unexpectedly and is restarting. Retry the action.' });
      }
      this.pending.clear();
      if (this.restarts++ < 5) setTimeout(() => this.start(), 300);
    });
  }

  async call(cmd, args = {}) {
    await this.ready;
    const id = this.nextId++;
    return new Promise((resolvePromise) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        resolvePromise({ ok: false, error: `Engine did not answer '${cmd}' within ${REQUEST_TIMEOUT_MS / 1000}s.` });
      }, REQUEST_TIMEOUT_MS);
      this.pending.set(id, { resolve: resolvePromise, timer });
      this.proc.stdin.write(JSON.stringify({ id, cmd, args }) + '\n');
    });
  }
}

const engine = new EngineProcess(ENGINE_PATH);

// --------------------------------------------------------------------- HTTP
const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css',
  '.svg': 'image/svg+xml', '.json': 'application/json', '.woff2': 'font/woff2', '.png': 'image/png',
  '.ico': 'image/x-icon',
};

function send(res, status, body, type = 'application/json') {
  res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' });
  res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
}

function readBody(req) {
  return new Promise((resolveBody, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > 1_000_000) { reject(new Error('Request body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolveBody(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function serveStatic(req, res, pathname) {
  if (!existsSync(STATIC_DIR)) {
    send(res, 404, 'Frontend not built. Run "npm run build" in web/ or use the Vite dev server.', 'text/plain');
    return;
  }
  const safe = normalize(decodeURIComponent(pathname)).replace(/^([/\\])+/, '');
  let file = join(STATIC_DIR, safe);
  if (!file.startsWith(STATIC_DIR) || !existsSync(file) || statSync(file).isDirectory()) file = join(STATIC_DIR, 'index.html');
  res.writeHead(200, { 'Content-Type': MIME[extname(file)] || 'application/octet-stream' });
  res.end(readFileSync(file));
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  if (!url.pathname.startsWith('/api/')) { serveStatic(req, res, url.pathname); return; }
  const cmd = url.pathname.slice('/api/'.length);
  try {
    if (cmd === 'health') {
      const reply = await engine.call('ping');
      send(res, 200, { ok: true, engine: ENGINE_PATH, reply });
      return;
    }
    if (!COMMANDS.has(cmd)) { send(res, 404, { ok: false, error: `Unknown API command '${cmd}'` }); return; }
    let args = {};
    if (req.method === 'POST') {
      const raw = await readBody(req);
      if (raw.trim()) {
        try { args = JSON.parse(raw); } catch { send(res, 400, { ok: false, error: 'Request body is not valid JSON' }); return; }
      }
    } else if (req.method === 'GET') {
      for (const [k, v] of url.searchParams) args[k] = v;
    } else {
      send(res, 405, { ok: false, error: 'Use GET or POST' });
      return;
    }
    const reply = await engine.call(cmd, args);
    send(res, reply.ok ? 200 : 400, { ok: reply.ok, result: reply.result, error: reply.error, micros: reply.micros });
  } catch (err) {
    send(res, 503, { ok: false, error: err.message });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`Sentinel API listening on http://${HOST}:${PORT}  (engine: ${ENGINE_PATH})`);
});

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => { engine.proc?.kill(); process.exit(0); });
}
