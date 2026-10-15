/**
 * VAULT — 15 space-hard tables inside the VM (~300KB of encoded material).
 *
 * Each vault is a 3400-entry 16-bit table. Mixer is 15 chained lookups:
 *   x ← x + T_k[(x + h + k) mod L] · 65537
 * Dumping one table does not yield the mixer: order, stride and the other
 * 14 tables are required. Applied to mill salts + K-chain (init / hist).
 */

export type VaultRng = () => number;

export const VAULT_COUNT = 15;
export const VAULT_LEN = 3400;

export type VaultProfile = {
  tables: number[][];
  stride: number[];
};

export function createVaultProfile(rng: VaultRng): VaultProfile {
  const tables: number[][] = [];
  const stride: number[] = [];
  for (let v = 0; v < VAULT_COUNT; v++) {
    const t = new Array<number>(VAULT_LEN);
    let x = (Math.floor(rng() * 0xfffffffe) + 1) >>> 0;
    for (let i = 0; i < VAULT_LEN; i++) {
      x = (Math.imul(x, 1664525) + 1013904223 + v * 97 + i) >>> 0;
      t[i] = 10000 + (x % 90000);
    }
    tables.push(t);
    stride.push(1 + Math.floor(rng() * (VAULT_LEN - 1)));
  }
  return { tables, stride };
}

export function vaultMix(x: number, h: number, pr: VaultProfile): number {
  let v = x >>> 0;
  const hv = h >>> 0;
  for (let k = 0; k < VAULT_COUNT; k++) {
    const t = pr.tables[k]!;
    const s = pr.stride[k]!;
    const idx = (v + hv * s + k * 131) % VAULT_LEN;
    v = (v + t[idx]! * 65537) >>> 0;
  }
  return v >>> 0;
}

export function vaultRoundtripOk(pr: VaultProfile): boolean {
  const a = vaultMix(0x12345678, 99, pr);
  return a === vaultMix(0x12345678, 99, pr) && a !== vaultMix(1, 2, pr);
}

function emitTable(t: number[]): string {
  const parts: string[] = new Array(t.length);
  for (let i = 0; i < t.length; i++) parts[i] = String(t[i]);
  return parts.join(",");
}

/** Lua `_vt(x,h)` plus 15 tables. Material is the protection. */
export function emitVaultLua(pr: VaultProfile, fn: string): string {
  const tabs: string[] = [];
  for (let i = 0; i < VAULT_COUNT; i++) {
    tabs.push(`${fn}t${i}={${emitTable(pr.tables[i]!)}}`);
  }
  const pack = tabs.join(";");
  const arr = Array.from({ length: VAULT_COUNT }, (_, i) => `${fn}t${i}`).join(",");
  const st = pr.stride.join(",");
  return (
    `local ${pack};` +
    `local ${fn}T={${arr}};local ${fn}S={${st}};` +
    `local function ${fn}(_x,_h)` +
    `_x=_x%4294967296;_h=_h%4294967296;` +
    `for _k=1,${VAULT_COUNT} do local _t=${fn}T[_k];local _s=${fn}S[_k];` +
    `local _idx=(_x+_h*_s+(_k-1)*131)%${VAULT_LEN};` +
    `_idx=math.floor(_idx);if _idx<0 then _idx=_idx+${VAULT_LEN} end;` +
    `_x=(_x+_t[_idx+1]*65537)%4294967296 end;` +
    `return _x end;`
  );
}

export function vaultEncodedBytes(pr: VaultProfile): number {
  let n = 0;
  for (const t of pr.tables) n += emitTable(t).length;
  return n;
}
