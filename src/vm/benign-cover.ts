/**
 * Narrow benign cover (Elastic "double fond" style).
 *
 * One small Roblox-utility façade so a blind paste-agent can stop on a
 * plausible story. Size-capped. Not a decoy megabyte and not a claim that
 * a careful reader will miss the VM behind it.
 */

const COVER_CAP = 1400;

const COVER =
  `local function _epCover()` +
  `local M={}` +
  `function M.pad(px,py) px=px or 8;py=py or 8;return {l=px,t=py,r=px,b=py} end;` +
  `function M.lerp(a,b,t) return a+(b-a)*(t or 0) end;` +
  `function M.clamp(n,lo,hi) if n<lo then return lo end;if n>hi then return hi end;return n end;` +
  `function M.offset(p,dx,dy) return {x=(p.x or 0)+(dx or 0),y=(p.y or 0)+(dy or 0)} end;` +
  `return M end;` +
  `local _epUi=_epCover();` +
  `local _epSink=_epUi.clamp(_epUi.lerp(0,1,0),0,1);`;

export function emitBenignCover(): string {
  if (COVER.length > COVER_CAP) {
    throw new Error(`[EP-V2] benign cover ${COVER.length} exceeds cap ${COVER_CAP}`);
  }
  return COVER;
}

export function benignCoverLength(): number {
  return COVER.length;
}

export const BENIGN_COVER_CAP = COVER_CAP;
