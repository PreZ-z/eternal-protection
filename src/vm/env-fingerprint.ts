/**
 * Env fingerprint → key schedule (Phase 16 / Phase 75 logger-safe)
 *
 * Mix deterministic IEEE / table-length / arithmetic bits into Weave/Tide salts
 * so a wrong env yields wrong keys → garbage decrypt / VIP mac fail.
 *
 * Phase 75: NO bit32, NO pcall, NO string.char, NO debug, NO print. Loggers that
 * wrap those as methods used to turn the old probe into `nil` / invalid-char.
 * Probes are only `#` of tables/strings we just allocated and IEEE identities
 * that Lua itself cannot lie about without breaking the VM.
 *
 * No soft fallback to the build-expected constant — a spoofed `__len` or a
 * broken double model yields a different fingerprint and the mill will not open.
 */

export type EnvFpRng = () => number;

function step(fp: number, v: number): number {
  return (Math.imul(fp, 33) + (v | 0)) >>> 0;
}

/** Build-time expected fingerprint — mirrors emitEnvFingerprintLua probes. */
export function expectedEnvFingerprint(): number {
  let fp = 0x6c8e9d2b >>> 0;
  fp = step(fp, 1); // 2^53 == 2^53+1
  fp = step(fp, 0); // #""
  fp = step(fp, 2); // #"xy"
  fp = step(fp, 3); // #{1,2,3}
  fp = step(fp, 0); // #{a=1} hash-only
  fp = step(fp, 1); // 7*7+1==50
  fp = step(fp, 1); // 1e16+1==1e16
  fp = step(fp, 1); // (1+2)*3==9
  fp = step(fp, 30); // 1^2+2^2+3^2+4^2
  fp = step(fp, 1); // (0/0)~=(0/0) NaN
  fp = step(fp, 1); // (1/0)>0 inf
  fp = step(fp, 2); // #{false,false}
  fp = (Math.imul(fp, 65599) + 0x6c8e9d2b) >>> 0;
  if (fp === 0) fp = 1;
  return fp >>> 0;
}

/**
 * Emit Lua that computes the same fingerprint at runtime.
 * Pure arithmetic + length + IEEE. No pcall, no bit32, no char.
 */
export function emitEnvFingerprintLua(outName: string, _expected: number): string {
  return (
    `do local _f=0x6C8E9D2B;` +
    `_f=(_f*33+((2^53==(2^53+1)) and 1 or 0))%4294967296;` +
    `_f=(_f*33+(#""))%4294967296;` +
    `_f=(_f*33+(#"xy"))%4294967296;` +
    `do local _t={1,2,3};_f=(_f*33+(#_t))%4294967296 end;` +
    `do local _t={a=1};_f=(_f*33+(#_t))%4294967296 end;` +
    `_f=(_f*33+(((7*7+1)==50) and 1 or 0))%4294967296;` +
    `_f=(_f*33+(((1e16+1)==1e16) and 1 or 0))%4294967296;` +
    `_f=(_f*33+(((1+2)*3==9) and 1 or 0))%4294967296;` +
    `do local _a=0;for _i=1,4 do _a=_a+_i*_i end;_f=(_f*33+_a)%4294967296 end;` +
    `_f=(_f*33+(((0/0)~=(0/0)) and 1 or 0))%4294967296;` +
    `_f=(_f*33+(((1/0)>0) and 1 or 0))%4294967296;` +
    `do local _t={false,false};_f=(_f*33+(#_t))%4294967296 end;` +
    `_f=(_f*65599+0x6C8E9D2B)%4294967296;` +
    `if _f==0 then _f=1 end;` +
    `${outName}=_f;end`
  );
}

/** Mix fingerprint into a salt (uint32). */
export function mixSaltWithEnvFp(salt: number, envFp: number): number {
  return (salt ^ envFp) >>> 0;
}
