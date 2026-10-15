import { protect } from "../dist/core/protect.js";

const o = protect("print(1+2)", { tier: "hostile", seed: 0xe7e2a101 });
const decoded = new Map();
const re = /"((?:\\[0-9]{1,3})+)"/g;
let m;
while ((m = re.exec(o))) {
  const s = m[1].replace(/\\([0-9]{1,3})/g, (_, d) => String.fromCharCode(+d));
  if (/[A-Za-z]/.test(s)) decoded.set(s, (decoded.get(s) || 0) + 1);
}
const escCount = (o.match(/\\[0-9]{2,3}/g) || []).length;
console.log("len", o.length, "backslash-digits", escCount, "decoded names", decoded.size);
console.log([...decoded.entries()].sort((a, b) => b[1] - a[1]).slice(0, 50));
console.log("head", o.slice(0, 350));
