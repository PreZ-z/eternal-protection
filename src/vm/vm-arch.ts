/**
 * Per-build VM dialect plan.
 *
 * This is not a second bytecode format. The peel stack (field protect, Weave,
 * Feistel, ONYX) is shared, so a proto-local wire map applied under those
 * peels would desync JMP rewrite. What changes per seed, and is actually
 * executed:
 *   - fusion window (cost model; hostile caps at 3 until a longer
 *     superinstruction has a semantics proof)
 *   - which proven superops are armed
 *   - each proto already has its own physical cursor (next[] / entry)
 *
 * Windows of 4–7 are rejected by the cost model on purpose. A wrong
 * superinstruction is a silent behavior bug, not more protection.
 */
export interface VmArchPlan {
  /** Max instructions a superop may swallow. Hostile: 3. */
  fusionWindow: number;
  /** Stochastic keep rate for a matched window. */
  fusionRate: number;
  /** Operand families the register file already mixes (RR via MOVE, RK via RK()). */
  operandFamilies: ("RR" | "RK" | "RI")[];
  /** Physical cursor is per proto (vip-perm), not one linear PC. */
  cursor: "logical-block+physical-row";
  /** True when a longer window was requested and refused. */
  windowClamped: boolean;
}

export function planVmArch(seed: number, mode: "mini" | "normal" | "hostile" = "hostile"): VmArchPlan {
  const s = seed >>> 0;
  const want = mode === "mini" ? 2 : mode === "normal" ? 2 + (s % 3) : 3 + (s % 5);
  const cap = mode === "hostile" ? 3 : mode === "normal" ? 4 : 2;
  const fusionWindow = Math.min(want, cap);
  const fusionRate = mode === "hostile" ? 0.78 + ((s % 17) / 100) : 0.55 + ((s % 20) / 100);
  return {
    fusionWindow,
    fusionRate: Math.min(0.97, fusionRate),
    operandFamilies: ["RR", "RK", "RI"],
    cursor: "logical-block+physical-row",
    windowClamped: want > fusionWindow,
  };
}
