/**
 * Vercel Node serverless function: POST /api/obfuscate
 * Engine stays server-side via dist/ (built by npm run build).
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import { obfuscateCode } from "../dist/api-entry.js";

const MAX_SOURCE_CHARS = 60_000;
const ALLOWED_TIERS = new Set(["lite", "standard"]);

type VercelLikeReq = IncomingMessage & {
  body?: unknown;
  method?: string;
};

type VercelLikeRes = ServerResponse & {
  status?: (code: number) => VercelLikeRes;
  json?: (body: unknown) => void;
  setHeader(name: string, value: string | number | readonly string[]): this;
};

function setCors(res: VercelLikeRes): void {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
}

function sendJson(res: VercelLikeRes, status: number, body: unknown): void {
  if (typeof res.status === "function" && typeof res.json === "function") {
    res.status(status).json(body);
    return;
  }
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.end(JSON.stringify(body));
}

function readRawBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

async function parseBody(req: VercelLikeReq): Promise<Record<string, unknown>> {
  if (req.body !== undefined && req.body !== null) {
    if (typeof req.body === "string") {
      const raw = req.body.trim();
      if (!raw) return {};
      return JSON.parse(raw) as Record<string, unknown>;
    }
    if (typeof req.body === "object") {
      return req.body as Record<string, unknown>;
    }
  }
  const raw = (await readRawBody(req)).trim();
  if (!raw) return {};
  return JSON.parse(raw) as Record<string, unknown>;
}

function mapTier(body: Record<string, unknown>): "lite" | "standard" {
  const raw = (body.mode ?? body.tier ?? "standard") as unknown;
  const s = typeof raw === "string" ? raw.toLowerCase() : "standard";
  // "hostile" tier is disabled: it is broken, so map it down to the safe
  // "standard" tier rather than rejecting, to avoid breaking existing callers.
  if (s === "hostile") return "standard";
  return ALLOWED_TIERS.has(s) ? (s as "lite" | "standard") : "standard";
}

export default async function handler(
  req: VercelLikeReq,
  res: VercelLikeRes
): Promise<void> {
  setCors(res);

  const method = (req.method || "GET").toUpperCase();

  if (method === "OPTIONS") {
    res.statusCode = 204;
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

  let body: Record<string, unknown>;
  try {
    body = await parseBody(req);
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
    typeof body.seed === "number" && Number.isFinite(body.seed)
      ? (body.seed as number)
      : undefined;

  const t0 = Date.now();
  try {
    const output = obfuscateCode(sourceRaw, { tier, seed });
    const elapsed_ms = Date.now() - t0;
    const output_bytes = Buffer.byteLength(output, "utf8");
    sendJson(res, 200, { output, output_bytes, elapsed_ms });
  } catch {
    sendJson(res, 500, { error: "build failed" });
  }
}
