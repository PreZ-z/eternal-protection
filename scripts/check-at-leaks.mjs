import { protect } from "../dist/core/protect.js";

function codeOutside(s) {
  let o = "";
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (c === '"' || c === "'") {
      const q = c;
      i++;
      while (i < s.length) {
        if (s[i] === "\\" && i + 1 < s.length) {
          i += 2;
          continue;
        }
        const d = s[i++];
        if (d === q) break;
      }
      continue;
    }
    if (c === "[" && (s[i + 1] === "[" || s[i + 1] === "=")) {
      let k = i + 1;
      let eq = 0;
      while (s[k] === "=") {
        eq++;
        k++;
      }
      if (s[k] === "[") {
        const close = "]" + "=".repeat(eq) + "]";
        const end = s.indexOf(close, k + 1);
        if (end !== -1) {
          i = end + close.length;
          continue;
        }
      }
    }
    o += c;
    i++;
  }
  return o;
}

process.env.EP_DUMP_INTERN = "1";
const internBuf = { text: "" };
const origErr = console.error;
console.error = (...args) => {
  internBuf.text += args.map(String).join(" ") + "\n";
  origErr.apply(console, args);
};
const o = protect("print(1+2)", { tier: "hostile", seed: 0xe7e2a101 });
console.error = origErr;
const internLine = (internBuf.text.split("\n").find((l) => l.startsWith("[intern] ")) || "").slice(9);
const internNames = internLine ? internLine.split("\t").filter(Boolean) : [];
const code = codeOutside(o);
const r = {
  len: o.length,
  debugIdent: /\bdebug\b/.test(code),
  sethookIdent: /\bsethook\b/.test(code),
  debugEsc: code.includes("\\100\\101\\98\\117\\103"),
  sethookEsc: code.includes("\\115\\101\\116\\104\\111\\111\\107"),
  oatn: code.includes("_oatn"),
  badf00d: /0x0BADF00D|0x0badf00d|0xF00D0BAD|0xf00d0bad/.test(o),
  khh: /_khh\s*=\s*\{/.test(code),
  players: /\bPlayers\b/.test(code),
  getService: /\bGetService\b/.test(code),
  placeId: /\bPlaceId\b/.test(code),
  jobId: /\bJobId\b/.test(code),
  restore: /\brestorefunction\b/.test(code),
  getinfo: /\bgetinfo\b/.test(code),
  typeType: /type\s*\(\s*type\s*\)/.test(code),
  pcallFn: /pcall\s*\(\s*function\s*\(/.test(code),
  envOrG: /\(_ENV\s+or\s+_G\)/.test(code) || /_ENV\s+or\s+_G/.test(code),
  bareG: /\b_G\b/.test(code),
  fnTable: /=\s*\{\s*\}\s*,\s*\{\s*\}\s*;?\s*\w+\s*\[/.test(code),
  internAt: internNames.some((n) =>
    /^(debug|sethook|gethook|getinfo|Players|GetService|PlaceId|JobId|restorefunction|game|Heartbeat|loadstring|load|getfenv|Instance)$/.test(n)
  ),
  internCount: internNames.length,
};
console.log(r);
const fail = Object.entries(r).filter(([k, v]) => {
  if (k === "len" || k === "internCount") return false;
  return v === true;
});
if (fail.length) {
  console.error("AT leak", fail.map(([k]) => k).join(","));
  process.exit(1);
}
console.error("[at-leaks] PASS");
