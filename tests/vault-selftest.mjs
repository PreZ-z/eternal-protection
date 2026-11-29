import {
  createVaultProfile,
  vaultMix,
  vaultRoundtripOk,
  emitVaultLua,
  vaultEncodedBytes,
  VAULT_COUNT,
} from "../dist/vm/eternal-vault.js";

function rng(seed) {
  let x = seed >>> 0;
  return () => {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    return x / 4294967296;
  };
}

const p = createVaultProfile(rng(7));
if (!vaultRoundtripOk(p)) {
  console.error("vault roundtrip");
  process.exit(1);
}
const bytes = vaultEncodedBytes(p);
if (bytes < 100000) {
  console.error("vault encoding too small", bytes);
  process.exit(1);
}
const lua = emitVaultLua(p, "v");
if (lua.length < 100000) {
  console.error("vault lua too small", lua.length);
  process.exit(1);
}
if (VAULT_COUNT !== 15) {
  console.error("need 15 vaults");
  process.exit(1);
}
const a = vaultMix(1, 2, p);
const b = vaultMix(1, 2, p);
if (a !== b) {
  console.error("not deterministic");
  process.exit(1);
}
console.log("vault-selftest PASS bytes", bytes, "lua", lua.length, "vaults", VAULT_COUNT);
