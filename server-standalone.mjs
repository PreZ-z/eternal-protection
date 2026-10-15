import http from "http";
import fs from "fs";
import path from "path";
import { fileURLToPath, pathToFileURL } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.join(__dirname, "public");
const PORT = Number(process.env.PORT || 8080);
const MAX_SOURCE_CHARS = 60_000;
const ALLOWED_TIERS = new Set(["lite", "standard", "hostile"]);

let pipeline = null;
async function getPipeline() {
  if (pipeline) return pipeline;
  const entry = path.join(__dirname, "dist", "api-entry.js");
  if (!fs.existsSync(entry)) {
    throw new Error("dist/api-entry.js missing. Run: npm run build");
  }
  pipeline = await import(pathToFileURL(entry).href);
  return pipeline;
}

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
  ".png": "image/png",
  ".webp": "image/webp",
  ".woff2": "font/woff2",
};

function setCors(res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
}

function sendJson(res, status, body) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(body));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function mapTier(body) {
  const raw = body.mode ?? body.tier ?? "standard";
  const s = typeof raw === "string" ? raw.toLowerCase() : "standard";
  return ALLOWED_TIERS.has(s) ? s : "standard";
}

async function handleObfuscate(req, res) {
  setCors(res);
  const method = (req.method || "GET").toUpperCase();

  if (method === "OPTIONS") {
    res.writeHead(204);
    res.end();
    return;
  }

  if (method === "GET") {
    sendJson(res, 200, { status: "ok" });
    return;
  }

  if (method !== "POST") {
    sendJson(res, 405, { error: "method not allowed" });
    return;
  }

  const raw = await readBody(req);
  let body;
  try {
    body = raw.trim() ? JSON.parse(raw) : {};
  } catch {
    sendJson(res, 400, { error: "invalid json" });
    return;
  }

  const sourceRaw = body.source ?? body.code;
  if (typeof sourceRaw !== "string") {
    sendJson(res, 400, { error: "missing source" });
    return;
  }
  if (sourceRaw.length > MAX_SOURCE_CHARS) {
    sendJson(res, 400, { error: "source too large" });
    return;
  }

  const tier = mapTier(body);
  const seed =
    typeof body.seed === "number" && Number.isFinite(body.seed) ? body.seed : undefined;

  const t0 = Date.now();
  try {
    const { obfuscateCode } = await getPipeline();
    const output = obfuscateCode(sourceRaw, { tier, seed });
    const elapsed_ms = Date.now() - t0;
    const output_bytes = Buffer.byteLength(output, "utf8");
    sendJson(res, 200, { output, output_bytes, elapsed_ms });
  } catch (e) {
    console.error("[API] build failed");
    sendJson(res, 500, { error: "build failed" });
  }
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url || "/", `http://${req.headers.host}`);

    if (url.pathname === "/api/obfuscate") {
      await handleObfuscate(req, res);
      return;
    }

    let rel = url.pathname === "/" ? "/index.html" : url.pathname;
    rel = path.normalize(rel).replace(/^(\.\.[/\\])+/, "");
    const filePath = path.join(publicDir, rel);
    if (
      !filePath.startsWith(publicDir) ||
      !fs.existsSync(filePath) ||
      fs.statSync(filePath).isDirectory()
    ) {
      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("Not found");
      return;
    }
    const ext = path.extname(filePath);
    res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream" });
    fs.createReadStream(filePath).pipe(res);
  } catch (e) {
    console.error(e);
    res.writeHead(500, { "Content-Type": "text/plain" });
    res.end("Internal error");
  }
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`Eternal Protection web: http://0.0.0.0:${PORT}`);
});
