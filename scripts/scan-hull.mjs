import { protect } from "../dist/core/protect.js";

const s = protect('print("hi")', { tier: "hostile", seed: 0x51edc001 });
console.error("len", s.length);
console.error("col780-920:", JSON.stringify(s.slice(780, 920)));
console.error("head500:", s.slice(0, 500));

function scanBalance(src) {
  let i = 0;
  const n = src.length;
  const stack = [];
  const isId = (c) => /[A-Za-z0-9_]/.test(c);
  const skipStr = (q) => {
    i++;
    while (i < n) {
      if (src[i] === "\\" && i + 1 < n) { i += 2; continue; }
      if (src[i] === q) { i++; return; }
      i++;
    }
  };
  while (i < n) {
    const c = src[i];
    if (c === '"' || c === "'") { skipStr(c); continue; }
    if (c === "[" && (src[i+1] === "[" || src[i+1] === "=")) {
      let eq = 0, k = i+1;
      while (src[k] === "=") { eq++; k++; }
      if (src[k] === "[") {
        const close = "]" + "=".repeat(eq) + "]";
        const end = src.indexOf(close, k+1);
        if (end !== -1) { i = end + close.length; continue; }
      }
    }
    if (/[A-Za-z_]/.test(c)) {
      let j = i+1;
      while (j < n && isId(src[j])) j++;
      const w = src.slice(i, j);
      const prev = i > 0 ? src[i-1] : " ";
      if (isId(prev)) { i = j; continue; }
      if (w === "function" || w === "if" || w === "do" || w === "repeat") {
        stack.push({ w, i });
      } else if (w === "end" || w === "until") {
        if (stack.length === 0) return { err: "extra "+w, i, around: src.slice(i-40, i+40) };
        stack.pop();
      }
      i = j;
      continue;
    }
    i++;
  }
  return { leftover: stack.slice(-8), depth: stack.length };
}
const b = scanBalance(s);
console.error("balance depth", b.depth, b.err || "", b.around || "");
if (b.leftover) {
  for (const x of b.leftover) {
    console.error("open", x.w, "at", x.i, JSON.stringify(s.slice(x.i, x.i+60)));
  }
}

const hits = [];
for (const pat of ["_atn", "_epn", "_epG", "_c15", "_atE", "load(", "loadstring", "string.char"]) {
  hits.push(pat + "=" + s.indexOf(pat));
}
console.error(hits.join(" "));
