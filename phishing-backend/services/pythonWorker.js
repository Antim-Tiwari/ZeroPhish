import { spawn } from "child_process";
import path from "path";
import { fileURLToPath } from "url";
import readline from "readline";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const APP_DIR = path.join(__dirname, "../app");
const SCRIPT_PATH = path.join(APP_DIR, "predict_simple.py");
const PYTHON_PATH =
  process.env.PYTHON_PATH || (process.platform === "win32" ? "python" : "python3");

let workerProcess = null;
let workerReady = false;
let requestCounter = 0;
const pendingRequests = new Map();

function rejectAllPending(reason) {
  for (const [id, entry] of pendingRequests.entries()) {
    clearTimeout(entry.timer);
    entry.reject(new Error(reason));
    pendingRequests.delete(id);
  }
}

function startWorker() {
  if (workerProcess) return;

  workerReady = false;
  workerProcess = spawn(PYTHON_PATH, ["-u", SCRIPT_PATH, "--worker"], {
    cwd: APP_DIR,
    stdio: ["pipe", "pipe", "pipe"],
  });

  const rl = readline.createInterface({ input: workerProcess.stdout });

  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      console.error("[Worker] Non-JSON output:", trimmed);
      return;
    }

    if (msg.ready) {
      workerReady = true;
      console.log("[Worker] Python ML worker ready");
      return;
    }

    const reqId = msg.id;
    if (reqId && pendingRequests.has(reqId)) {
      const entry = pendingRequests.get(reqId);
      clearTimeout(entry.timer);
      pendingRequests.delete(reqId);
      if (msg.error) {
        entry.reject(new Error(msg.error));
      } else {
        delete msg.id;
        entry.resolve(msg);
      }
    }
  });

  workerProcess.stderr.on("data", (data) => {
    const text = data.toString().trim();
    if (text) console.error("[Worker stderr]:", text);
  });

  workerProcess.on("exit", (code) => {
    console.warn(`[Worker] Exited with code ${code}`);
    workerReady = false;
    workerProcess = null;
    rejectAllPending("ML worker process exited unexpectedly");
  });

  workerProcess.on("error", (err) => {
    console.error("[Worker] Failed to start:", err.message);
    workerReady = false;
    workerProcess = null;
    rejectAllPending(`ML worker failed to start: ${err.message}`);
  });
}

export function isWorkerReady() {
  return Boolean(workerProcess && workerReady);
}

export function predictWithWorker(url, deepScan = false) {
  startWorker();

  return new Promise((resolve, reject) => {
    if (!workerProcess || !workerProcess.stdin.writable) {
      return reject(new Error("ML worker is not available"));
    }

    const id = `req_${++requestCounter}`;
    const timeoutMs = deepScan ? 25000 : 12000;

    const timer = setTimeout(() => {
      if (pendingRequests.has(id)) {
        pendingRequests.delete(id);
        reject(new Error("Prediction timed out"));
      }
    }, timeoutMs);

    pendingRequests.set(id, { resolve, reject, timer });

    const payload = JSON.stringify({ id, url, deep_scan: Boolean(deepScan) });
    workerProcess.stdin.write(payload + "\n");
  });
}

// Warm up worker on module load
startWorker();
