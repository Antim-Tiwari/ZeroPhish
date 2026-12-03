import express from "express";
import cors from "cors";
import predictSimple from "./routes/predict_simple.js";
import { isWorkerReady } from "./services/pythonWorker.js";

const app = express();
app.set("trust proxy", 1);
const corsOrigin = process.env.CORS_ORIGIN || "*";

// Security headers
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-XSS-Protection", "0");
  next();
});

app.use(
  cors({
    origin: corsOrigin,
    methods: ["GET", "POST"],
    credentials: corsOrigin !== "*",
  })
);
app.use(express.json({ limit: "64kb" }));

// In-memory sliding-window rate limiter (60 req/min per IP on /predict)
const RATE_WINDOW_MS = 60 * 1000;
const RATE_LIMIT = Number(process.env.RATE_LIMIT_PER_MIN || 60);
const rateBuckets = new Map();

function rateLimiter(req, res, next) {
  const ip = req.ip || req.socket.remoteAddress || "unknown";
  const now = Date.now();
  const timestamps = (rateBuckets.get(ip) || []).filter((t) => now - t < RATE_WINDOW_MS);

  if (timestamps.length >= RATE_LIMIT) {
    return res.status(429).json({ error: "Too many requests. Please slow down." });
  }

  timestamps.push(now);
  if (rateBuckets.size > 2000) {
    rateBuckets.clear();
  }
  rateBuckets.set(ip, timestamps);
  next();
}

app.get("/health", (req, res) => {
  res.json({
    status: "ok",
    workerReady: isWorkerReady(),
    uptimeSeconds: Math.round(process.uptime()),
  });
});

app.use("/predict", rateLimiter, predictSimple);

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`Backend running on port ${PORT}`);
});
