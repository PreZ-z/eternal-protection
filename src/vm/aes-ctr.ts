/**
 * Vesper SPN behind the old aes-ctr names.
 * Not NIST AES — custom S-box, poly 0x1BD, 16 rounds, Mix 7/3/1/1.
 */
export {
  createAesProfile,
  aesKey16,
  aesIv16,
  aes128CtrEncrypt,
  aesEncryptBytes,
  aesPeelSealed,
  emitAes128CtrLua,
  emitAesSlotPeelLua,
} from "./eternal-vesper.js";
export type { VesperRng as AesRng } from "./eternal-vesper.js";
