#!/usr/bin/env node
/**
 * Local harness: transpile api/obfuscate.ts and invoke the default handler
 * with a fake Vercel-like req/res (status/json helpers).
 */
import fs from "fs";
import path from "path";
import { fileURLToPath, pathToFileURL } from "url";
import ts from "typescript";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.join(__dirname, "..");
const apiTs = path.join(root, "api", "obfuscate.ts");
const outJs = path.join(root, "api", "obfuscate.harness.mjs");

const source = fs.readFileSync(apiTs, "utf8");
const { outputText } = ts.transpileModule(source, {
  compilerOptions: {
    module: ts.ModuleKind.ESNext,
    target: ts.ScriptTarget.ES2022,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
    esModuleInterop: true,
    skipLibCheck: true,
  },
  fileName: "obfuscate.ts",
});
fs.writeFileSync(outJs, outputText);

const { default: handler } = await import(pathToFileURL(outJs).href + "?t=" + Date.now());

function makeRes() {
  const state = { statusCode: 200, body: null, headers: {} };
  const res = {
    statusCode: 200,
    setHeader(k, v) {
      state.headers[k.toLowerCase()] = v;
      return res;
    },
    status(code) {
      state.statusCode = code;
      res.statusCode = code;
      return res;
    },
    json(body) {
      state.body = body;
      res.statusCode = state.statusCode;
    },
    end(body) {
      if (body !== undefined && state.body === null) {
        try {
          state.body = JSON.parse(body);
        } catch {
          state.body = body;
        }
      }
    },
    _state: state,
  };
  return res;
}

function makeReq(method, body) {
  return {
    method,
    body,
    headers: { "content-type": "application/json" },
    on() {},
  };
}

const sourceCode =
  'local function f(n) if n<=1 then return 1 end return n*f(n-1) end print(f(5), "hi")';

const results = {};

// GET health
{
  const res = makeRes();
  await handler(makeReq("GET"), res);
  results.health = { status: res._state.statusCode, body: res._state.body };
}

// POST each mode
for (const mode of ["lite", "standard", "hostile"]) {
  const res = makeRes();
  const t0 = Date.now();
  await handler(makeReq("POST", { source: sourceCode, mode }), res);
  results[mode] = {
    http: res._state.statusCode,
    elapsed_wall_ms: Date.now() - t0,
    body_keys: res._state.body && typeof res._state.body === "object"
      ? Object.keys(res._state.body)
      : [],
    output_bytes: res._state.body?.output_bytes,
    elapsed_ms: res._state.body?.elapsed_ms,
    output_len: typeof res._state.body?.output === "string" ? res._state.body.output.length : 0,
    error: res._state.body?.error,
  };
  if (typeof res._state.body?.output === "string") {
    fs.writeFileSync(`/tmp/ep-verify/harness-${mode}.lua`, res._state.body.output);
  }
}

// oversized
{
  const res = makeRes();
  await handler(makeReq("POST", { source: "x".repeat(60001), mode: "lite" }), res);
  results.oversized = { status: res._state.statusCode, body: res._state.body };
}

// malformed — string body that isn't JSON, using stream-less path: pass invalid via body string
{
  const res = makeRes();
  await handler(makeReq("POST", "{not json"), res);
  results.malformed = { status: res._state.statusCode, body: res._state.body };
}

// legacy {code,tier}
{
  const res = makeRes();
  await handler(makeReq("POST", { code: 'print(1)', tier: "lite" }), res);
  results.legacy = {
    status: res._state.statusCode,
    has_output: typeof res._state.body?.output === "string" && res._state.body.output.length > 0,
  };
}

console.log(JSON.stringify(results, null, 2));
