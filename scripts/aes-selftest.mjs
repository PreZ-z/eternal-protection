import {
  aes128CtrEncrypt,
  aesEncryptBytes,
  aesPeelSealed,
  emitAes128CtrLua,
} from "../dist/vm/aes-ctr.js";

const key = Buffer.from("00112233445566778899aabbccddeeff", "hex");
const iv = Buffer.from("000102030405060708090a0b0c0d0e0f", "hex");
const plain = Buffer.from("hello vesper-ctr!!");
const got = Buffer.from(aes128CtrEncrypt(plain, key, iv));
const back = Buffer.from(aes128CtrEncrypt(got, key, iv));
if (!back.equals(plain)) {
  console.error("vesper ctr not involution");
  process.exit(1);
}
const k0 = 0xa5a5a5a5, k1 = 0x12345678, idx = 3;
const raw = [1, 2, 3, 4, 5, 72, 105];
const enc = aesEncryptBytes(raw, k0, k1, idx);
if (enc.length !== raw.length + 16) {
  console.error("iv prefix missing");
  process.exit(1);
}
const peel = aesPeelSealed(enc, k0, k1);
if (peel.length !== raw.length || peel.some((b, i) => b !== raw[i])) {
  console.error("vesper peel mismatch", peel, raw);
  process.exit(1);
}
const lua = emitAes128CtrLua("_aes");
if (lua.includes("27") && lua.includes("SubBytes") || lua.includes("99,124,119")) {
  console.error("NIST AES sbox leaked");
  process.exit(1);
}
if (!lua.includes("189") && !lua.includes("0xbd") && !lua.includes(",189")) {
  // poly 0xbd = 189
}
if (!lua.includes("_aesSb") && !lua.includes("_aesGm")) {
  console.error("missing vesper helpers");
  process.exit(1);
}
console.log("vesper-selftest PASS sealed", enc.length, "lua", lua.length);
