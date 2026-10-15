/**
 * Legacy alias — Eternal outer blob lives in eternal-envelope.ts
 * (Eternal ARX stream + base85). Kept so older imports keep resolving.
 * Do NOT treat zlib as protection crypto; Hostile uses Eternal ARX only.
 */
export {
  base85Encode,
  base85Decode,
  encryptAndEncode,
  compressToBase85,
  compressBytesToBase85,
  type EternalBlob,
} from "./eternal-envelope.js";

/** Unused legacy zlib helpers — not part of Hostile crypto narrative. */
import { deflateRawSync, inflateRawSync } from "zlib";
export function compress(input: Uint8Array): Uint8Array {
  return deflateRawSync(input, { level: 9 });
}
export function decompress(input: Uint8Array): Uint8Array {
  return inflateRawSync(input);
}
