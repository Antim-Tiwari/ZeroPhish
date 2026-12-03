import express from "express";
import { predictWithWorker } from "../services/pythonWorker.js";

const router = express.Router();

const MAX_URL_LENGTH = 2048;
const MAX_BATCH_SIZE = 20;
const CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const MAX_CACHE_ENTRIES = 500;

const scanCache = new Map();

function getCached(key) {
  const entry = scanCache.get(key);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    scanCache.delete(key);
    return null;
  }
  return entry.data;
}

function setCached(key, data) {
  if (scanCache.size >= MAX_CACHE_ENTRIES) {
    const oldestKey = scanCache.keys().next().value;
    scanCache.delete(oldestKey);
  }
  scanCache.set(key, { data, expiresAt: Date.now() + CACHE_TTL_MS });
}

function validateUrlInput(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") {
    return { valid: false, error: "URL is required" };
  }
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { valid: false, error: "URL cannot be empty" };
  }
  if (trimmed.length > MAX_URL_LENGTH) {
    return { valid: false, error: `URL exceeds maximum length of ${MAX_URL_LENGTH} characters` };
  }
  if (/\s/.test(trimmed)) {
    return { valid: false, error: "URL must not contain whitespace" };
  }
  return { valid: true, url: trimmed };
}

async function runPrediction(url, deepScan) {
  const cacheKey = `${deepScan ? "deep" : "fast"}:${url}`;
  const cached = getCached(cacheKey);
  if (cached) {
    return { ...cached, cached: true };
  }

  const result = await predictWithWorker(url, deepScan);
  setCached(cacheKey, result);
  return { ...result, cached: false };
}

router.post("/", async (req, res) => {
  const { url, deepScan = false } = req.body || {};
  const check = validateUrlInput(url);

  if (!check.valid) {
    return res.status(400).json({ error: check.error });
  }

  try {
    const result = await runPrediction(check.url, Boolean(deepScan));
    return res.json(result);
  } catch (err) {
    console.error("Prediction Error:", err.message);
    const isProd = process.env.NODE_ENV === "production";
    return res.status(500).json({
      error: "Prediction failed",
      ...(isProd ? {} : { details: err.message }),
    });
  }
});

router.post("/batch", async (req, res) => {
  const { urls, deepScan = false } = req.body || {};
  if (!Array.isArray(urls) || urls.length === 0) {
    return res.status(400).json({ error: "urls array is required" });
  }
  if (urls.length > MAX_BATCH_SIZE) {
    return res.status(400).json({ error: `Maximum ${MAX_BATCH_SIZE} URLs per batch` });
  }

  const results = [];
  for (const rawUrl of urls) {
    const check = validateUrlInput(rawUrl);
    if (!check.valid) {
      results.push({ url: String(rawUrl || ""), error: check.error });
      continue;
    }
    try {
      const pred = await runPrediction(check.url, Boolean(deepScan));
      results.push(pred);
    } catch (err) {
      results.push({ url: check.url, error: err.message || "Prediction failed" });
    }
  }

  return res.json({ count: results.length, results });
});

export default router;
