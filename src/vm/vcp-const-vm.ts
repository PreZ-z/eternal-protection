/**
 * Phase 67 — Virtualized Constant Protection
 *
 * openK is not a straight-line Lua recipe (flatten → peel → concat). It is a
 * tiny bytecode VM: per-build opcode remap, decoy ops, table-driven program.
 * A lifter that inlines "the constant decoder" still has to emulate this ISA.
 * Nested under Stage-0 (S-box) + Aegis peel — two VMs deep for one LOADK.
 */

export type VcpRng = () => number;

const VCP_SEM = {
  HALT: 0,
  FLAT: 1,
  PEEL: 2,
  MAT: 3,
  DECOY: 4,
} as const;

function permOps(rng: VcpRng): number[] {
  const ops = [0, 1, 2, 3, 4];
  for (let i = ops.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const t = ops[i]!;
    ops[i] = ops[j]!;
    ops[j] = t;
  }
  return ops;
}

function ident(rng: VcpRng, n = 3): string {
  const a = "abcdefghjkmnpqrstuvwxyz";
  let s = "_";
  for (let i = 0; i < n; i++) s += a[Math.floor(rng() * a.length)]!;
  return s;
}

/**
 * Encrypt-until-use opener as a nested VM. Same semantics as emitAegisOpenKLua:
 * copy + flatten + peel + typed materialize, never write plaintext back.
 */
export function emitVcpOpenKLua(
  openName: string,
  slotPeelName: string,
  bmName: string,
  rng: VcpRng
): string {
  const wire = permOps(rng);
  const H = wire[VCP_SEM.HALT]!;
  const F = wire[VCP_SEM.FLAT]!;
  const P = wire[VCP_SEM.PEEL]!;
  const M = wire[VCP_SEM.MAT]!;
  const D = wire[VCP_SEM.DECOY]!;
  const prog = ident(rng, 2);
  const pc = ident(rng, 2);
  const acc = ident(rng, 2);
  const ins = ident(rng, 2);
  const op = ident(rng, 2);

  const decoyA = 1 + Math.floor(rng() * 9);
  const decoyB = 1 + Math.floor(rng() * 9);
  const rows: string[] = [
    `{${F}}`,
    `{${D},${decoyA}}`,
    `{${P}}`,
    `{${D},${decoyB}}`,
    `{${M}}`,
    `{${H}}`,
  ];
  if (rng() < 0.5) {
    rows.splice(1, 0, `{${D},${1 + Math.floor(rng() * 7)}}`);
  }

  const flatten =
    `t={};` +
    `if type(v[1])=="table" then ` +
    `for a=1,#v do local f=v[a];if type(f)=="table" then for b=1,#f do t[#t+1]=f[b] end else t[#t+1]=f end end ` +
    `else for j=1,#v do t[j]=v[j] end end`;

  const mat =
    `local tag=t[1] or 0;` +
    `if tag==1 then local o={};for j=2,#t do o[j-1]=(${bmName} and ${bmName}[t[j]]) or "" end;r=table.concat(o)` +
    ` elseif tag==2 then local u=(t[2] or 0)+(t[3] or 0)*256+(t[4] or 0)*65536+(t[5] or 0)*16777216;` +
    `if u>=2147483648 then r=u-4294967296 else r=u end` +
    ` elseif tag==3 then r=(t[2] or 0)~=0` +
    ` elseif tag==4 then local o={};for j=2,#t do o[j-1]=(${bmName} and ${bmName}[t[j]]) or "" end;r=tonumber(table.concat(o))` +
    ` elseif tag==5 then local k=t[2] or 0;` +
    `if k==1 then r=(1/0) elseif k==2 then r=(-1/0) elseif k==3 then r=-0 else r=(0/0) end` +
    ` else local o={};for j=1,#t do o[j]=(${bmName} and ${bmName}[t[j]]) or "" end;r=table.concat(o) end;` +
    `for j=1,#t do t[j]=nil end`;

  return (
    `local function ${openName}(KK,i)` +
    `local v=KK[i];if type(v)~="table" then return v end;` +
    `local t,r;local ${acc}=0;` +
    `local ${prog}={${rows.join(",")}};` +
    `local ${pc}=1;` +
    `while ${pc}>=1 and ${pc}<=#${prog} do ` +
    `local ${ins}=${prog}[${pc}];local ${op}=${ins}[1];` +
    `if ${op}==${H} then break ` +
    `elseif ${op}==${F} then ${flatten};${pc}=${pc}+1 ` +
    `elseif ${op}==${P} then ${slotPeelName}(t,i);${pc}=${pc}+1 ` +
    `elseif ${op}==${M} then ${mat};${pc}=${pc}+1 ` +
    `elseif ${op}==${D} then ${acc}=(${acc}+(${ins}[2] or 0))%256;${pc}=${pc}+1 ` +
    `else ${pc}=${pc}+1 end end;` +
    `return r end`
  );
}
