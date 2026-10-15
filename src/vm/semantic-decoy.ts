/**
 * Semantic decoys: a short valid register program (const, add, return),
 * not an empty fake handler. Never reached from the live VIP cursor.
 * Kept small on purpose.
 */

export function emitSemanticDecoy(seed: number): string {
  const k = (seed & 7) + 1;
  const imm = (seed >>> 3) & 15;
  return (
    `local _epDec={{` +
    `{${k}},` +
    `{1,10,29},` +
    `{0,0,0},` +
    `{${imm},1,2},` +
    `{0,0,0},` +
    `{},nil,0,2,false,{2,3,0},1` +
    `}};`
  );
}
