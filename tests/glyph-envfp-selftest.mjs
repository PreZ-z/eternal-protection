/**
 * Glyph literals + env fingerprint JS/Lua match (fengari if present).
 */
import { createRequire } from "node:module";
import { luaGlyphLiteral, emitGlyphLutLua, glyphIndex } from "../dist/vm/eternal-glyph.js";
import { expectedEnvFingerprint, emitEnvFingerprintLua } from "../dist/vm/env-fingerprint.js";

const lut = emitGlyphLutLua("_g");
if (!lut.startsWith("local _g={")) {
  console.error("glyph lut header");
  process.exit(1);
}
if (lut.includes(".char") || lut.includes("string.char")) {
  console.error("glyph lut contains char");
  process.exit(1);
}
if (luaGlyphLiteral(65) !== `"A"`) {
  console.error("glyph A", luaGlyphLiteral(65));
  process.exit(1);
}
if (luaGlyphLiteral(0) !== `"\\000"`) {
  console.error("glyph 0", luaGlyphLiteral(0));
  process.exit(1);
}
if (!glyphIndex("_g", "n").includes("_g[")) {
  console.error("glyph index");
  process.exit(1);
}

const fp = expectedEnvFingerprint();
if (fp === 0) {
  console.error("envfp zero");
  process.exit(1);
}
const lua = emitEnvFingerprintLua("_fp", fp);
if (/bit32|pcall|string\.char|\("A"\)\.char|debug|print/.test(lua)) {
  console.error("envfp uses logger-hookable API");
  process.exit(1);
}

let luaFp = null;
try {
  const require = createRequire(import.meta.url);
  const fengari = require("fengari");
  const L = fengari.lauxlib.luaL_newstate();
  fengari.lualib.luaL_openlibs(L);
  const src = lua + ";return _fp";
  const load = fengari.lauxlib.luaL_loadstring(L, fengari.to_luastring("return(function() " + src + " end)()"));
  if (load !== 0) {
    console.error("fengari load", fengari.to_jsstring(fengari.lua.lua_tostring(L, -1)));
    process.exit(1);
  }
  const st = fengari.lua.lua_pcall(L, 0, 1, 0);
  if (st !== 0) {
    console.error("fengari run", fengari.to_jsstring(fengari.lua.lua_tostring(L, -1)));
    process.exit(1);
  }
  luaFp = fengari.lua.lua_tonumber(L, -1);
} catch (e) {
  console.error("[skip] fengari", e && e.message);
}

if (luaFp != null && (luaFp >>> 0) !== (fp >>> 0)) {
  console.error("envfp mismatch js", fp >>> 0, "lua", luaFp >>> 0);
  process.exit(1);
}

console.log("glyph-envfp ok fp=" + (fp >>> 0) + (luaFp == null ? " (no fengari)" : " lua=match"));
