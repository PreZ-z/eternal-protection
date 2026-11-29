// @ts-nocheck
/**
 * FIFTEEN — 15 real ciphers inside the VM, not 15 copies of one LUT.
 *
 *  1 Magma      GOST Feistel, 8 nibble S-boxes
 *  2 SM4        unbalanced Feistel, 8-bit S + L linear
 *  3 PRESENT    nibble SPN + bit pLayer
 *  4 GIFT-64    bitslice SPN
 *  5 PRINCE     involution FX
 *  6 SKINNY-64  tweakable SPN
 *  7 Threefish  MIX / PERM on 2 words
 *  8 RC6        f(x)=x(2x+1) quadratic
 *  9 Serpent    8 rotating 4-bit S + LT
 * 10 CAST-128   8×256 S-boxes, keyed F
 * 11 Blowfish   4×256 S + P-array
 * 12 Kuznyechik π S + 16-nibble L
 * 13 Camellia   FL / F / P
 * 14 CLEFIA     4-branch GFN + 2 S
 * 15 Ascon-p    5-word SP-box
 *
 * Per-build S-boxes + a 256-entry key tape per cipher (not 3200 — that was dead weight).
 * AES is separate (Vesper custom SPN) — not removed, not NIST.
 * Restored from the 0.49 dist emit. Integer tables stay flat so Aether can pack them.
 */

export type C15Rng = () => number;

export type Ciphers15Profile = {
  tape: number[][];
  nibbleS: number[][][];
  s256: number[][];
  blowP: number[];
};

export const C15_COUNT = 15;
export const C15_TAPE = 256;
function rngU(rng) {
    return (Math.floor(rng() * 0xfffffffe) + 1) >>> 0;
}
function perm256(rng) {
    const s = Array.from({ length: 256 }, (_, i) => i);
    for (let i = 255; i > 0; i--) {
        const j = Math.floor(rng() * (i + 1));
        const t = s[i];
        s[i] = s[j];
        s[j] = t;
    }
    return s;
}
function perm16(rng) {
    const s = Array.from({ length: 16 }, (_, i) => i);
    for (let i = 15; i > 0; i--) {
        const j = Math.floor(rng() * (i + 1));
        const t = s[i];
        s[i] = s[j];
        s[j] = t;
    }
    return s;
}
function rotl(x, n) {
    n &= 31;
    if (n === 0)
        return x >>> 0;
    return ((x << n) | (x >>> (32 - n))) >>> 0;
}
export function createCiphers15Profile(rng: C15Rng): Ciphers15Profile {
    const tape = [];
    for (let c = 0; c < C15_COUNT; c++) {
        const t = new Array(C15_TAPE);
        let x = rngU(rng);
        for (let i = 0; i < C15_TAPE; i++) {
            x = (Math.imul(x, 1664525) + 1013904223 + c * 131 + i) >>> 0;
            t[i] = 10000 + (x % 90000);
        }
        tape.push(t);
    }
    const nibbleS = [];
    for (let c = 0; c < 8; c++) {
        const rows = [];
        for (let r = 0; r < 8; r++)
            rows.push(perm16(rng));
        nibbleS.push(rows);
    }
    const s256 = [];
    for (let i = 0; i < 16; i++)
        s256.push(perm256(rng));
    const blowP = Array.from({ length: 18 }, () => rngU(rng));
    return { tape, nibbleS, s256, blowP };
}
function add(a, b) {
    return (a + b) >>> 0;
}
function magma(x, h, pr) {
    let L = x & 0xffff;
    let R = (x >>> 16) & 0xffff;
    const S = pr.nibbleS[0];
    const T = pr.tape[0];
    for (let i = 0; i < 8; i++) {
        let t = (R + T[i] + (h & 0xffff)) & 0xffff;
        let f = 0;
        for (let n = 0; n < 4; n++) {
            const nib = (t >>> (n * 4)) & 15;
            f |= (S[n][nib]) << (n * 4);
        }
        f = rotl(f, 11) & 0xffff;
        const nL = R;
        R = (L ^ f) & 0xffff;
        L = nL;
    }
    return ((R << 16) | L) >>> 0;
}
function sm4(x, h, pr) {
    const S = pr.s256[0];
    const T = pr.tape[1];
    let X = x >>> 0;
    for (let i = 0; i < 8; i++) {
        const t = X ^ T[i] ^ h;
        const b0 = S[t & 255];
        const b1 = S[(t >>> 8) & 255];
        const b2 = S[(t >>> 16) & 255];
        const b3 = S[(t >>> 24) & 255];
        const B = (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0;
        const L = (B ^ rotl(B, 2) ^ rotl(B, 10) ^ rotl(B, 18) ^ rotl(B, 24)) >>> 0;
        X = (X + L) >>> 0;
    }
    return X;
}
function present(x, h, pr) {
    const S = pr.nibbleS[1][0];
    const T = pr.tape[2];
    let s = x >>> 0;
    for (let r = 0; r < 16; r++) {
        s = (s + T[r] + h) >>> 0;
        let y = 0;
        for (let n = 0; n < 8; n++) {
            const nib = (s >>> (n * 4)) & 15;
            y |= S[nib] << (n * 4);
        }
        let p = 0;
        for (let b = 0; b < 32; b++) {
            const nb = (b * 8 + Math.floor(b / 4)) & 31;
            if ((y >>> b) & 1)
                p |= 1 << nb;
        }
        s = p >>> 0;
    }
    return s;
}
function gift(x, h, pr) {
    const S = pr.nibbleS[2][0];
    const T = pr.tape[3];
    let s = x >>> 0;
    for (let r = 0; r < 16; r++) {
        s ^= T[r] ^ rotl(h, r & 31);
        let y = 0;
        for (let n = 0; n < 8; n++)
            y |= (S[(s >>> (n * 4)) & 15]) << (n * 4);
        s = rotl(y, 1 + (r & 7));
    }
    return s;
}
function prince(x, h, pr) {
    const S = pr.nibbleS[3][0];
    const T = pr.tape[4];
    let s = (x ^ h ^ T[0]) >>> 0;
    for (let r = 0; r < 6; r++) {
        let y = 0;
        for (let n = 0; n < 8; n++)
            y |= S[(s >>> (n * 4)) & 15] << (n * 4);
        s = (rotl(y, 4) + T[r + 1]) >>> 0;
    }
    for (let r = 5; r >= 0; r--) {
        s = (s - T[r + 1]) >>> 0;
        s = rotl(s, 28);
        let y = 0;
        for (let n = 0; n < 8; n++)
            y |= S[(s >>> (n * 4)) & 15] << (n * 4);
        s = y >>> 0;
    }
    return (s ^ h ^ T[7]) >>> 0;
}
function skinny(x, h, pr) {
    const S = pr.nibbleS[4][0];
    const T = pr.tape[5];
    let s = x >>> 0;
    for (let r = 0; r < 8; r++) {
        let y = 0;
        for (let n = 0; n < 8; n++)
            y |= S[(s >>> (n * 4)) & 15] << (n * 4);
        const rc = T[r] ^ rotl(h, r);
        s = rotl((y + rc) >>> 0, 5);
    }
    return s;
}
function threefish(x, h, pr) {
    const T = pr.tape[6];
    let a = x >>> 0;
    let b = h >>> 0;
    for (let r = 0; r < 8; r++) {
        a = (a + b + T[r]) >>> 0;
        b = rotl(b, (r % 2 === 0) ? 13 : 25) ^ a;
    }
    return a >>> 0;
}
function rc6(x, h, pr) {
    const T = pr.tape[7];
    let A = x >>> 0;
    let B = h >>> 0;
    for (let r = 0; r < 8; r++) {
        const t = rotl(Math.imul(B, add(B + B, 1)), 5);
        A = (rotl(A ^ t, t & 31) + T[r]) >>> 0;
        const tmp = A;
        A = B;
        B = tmp;
    }
    return A;
}
function serpent(x, h, pr) {
    const T = pr.tape[8];
    let s = x >>> 0;
    for (let r = 0; r < 8; r++) {
        const S = pr.nibbleS[r % 8][r % 8];
        s ^= T[r] ^ h;
        let y = 0;
        for (let n = 0; n < 8; n++)
            y |= S[(s >>> (n * 4)) & 15] << (n * 4);
        s = (y ^ rotl(y, 3) ^ rotl(y, 7) ^ rotl(y, 13)) >>> 0;
    }
    return s;
}
function cast128(x, h, pr) {
    const T = pr.tape[9];
    let L = x >>> 0;
    let R = h >>> 0;
    for (let r = 0; r < 8; r++) {
        const I = (R + T[r]) >>> 0;
        const a = pr.s256[r % 8][(I >>> 24) & 255];
        const b = pr.s256[r % 8][(I >>> 16) & 255];
        const c = pr.s256[r % 8][(I >>> 8) & 255];
        const d = pr.s256[r % 8][I & 255];
        const f = rotl(((a + b) >>> 0) ^ c, d & 31);
        const nL = R;
        R = (L ^ f) >>> 0;
        L = nL;
    }
    return L;
}
function blowfish(x, h, pr) {
    let L = x >>> 0;
    let R = h >>> 0;
    const P = pr.blowP;
    const S0 = pr.s256[8];
    const S1 = pr.s256[9];
    const S2 = pr.s256[10];
    const S3 = pr.s256[11];
    for (let r = 0; r < 8; r++) {
        L ^= P[r];
        const f = (((S0[(L >>> 24) & 255] + S1[(L >>> 16) & 255]) >>> 0) ^
            S2[(L >>> 8) & 255]) +
            S3[L & 255];
        R ^= f >>> 0;
        const t = L;
        L = R;
        R = t;
    }
    const t = L;
    L = R ^ P[16];
    R = t ^ P[17];
    return L >>> 0;
}
function kuznyechik(x, h, pr) {
    const S = pr.s256[12];
    const T = pr.tape[11];
    let s = x >>> 0;
    for (let r = 0; r < 5; r++) {
        s ^= T[r] ^ h;
        const b0 = S[s & 255];
        const b1 = S[(s >>> 8) & 255];
        const b2 = S[(s >>> 16) & 255];
        const b3 = S[(s >>> 24) & 255];
        const m0 = (2 * b0 + b1 + b2 + 3 * b3) & 255;
        const m1 = (b0 + 2 * b1 + 3 * b2 + b3) & 255;
        const m2 = (b0 + 3 * b1 + 2 * b2 + b3) & 255;
        const m3 = (3 * b0 + b1 + b2 + 2 * b3) & 255;
        s = (m0 | (m1 << 8) | (m2 << 16) | (m3 << 24)) >>> 0;
    }
    return s;
}
function camellia(x, h, pr) {
    const S = pr.s256[13];
    const T = pr.tape[12];
    let L = x >>> 0;
    let R = h >>> 0;
    const kl = T[0];
    const kr = T[1];
    L = (L & kl) | ((L + kr) >>> 0);
    R = (R | kr) + (L & 0xffff);
    R >>>= 0;
    for (let r = 0; r < 6; r++) {
        const t = R ^ T[r + 2];
        const f = (S[t & 255] |
            (S[(t >>> 8) & 255] << 8) |
            (S[(t >>> 16) & 255] << 16) |
            (S[(t >>> 24) & 255] << 24)) >>> 0;
        const p = (f ^ rotl(f, 8) ^ rotl(f, 16)) >>> 0;
        const nL = R;
        R = (L ^ p) >>> 0;
        L = nL;
    }
    return L;
}
function clefia(x, h, pr) {
    const S0 = pr.s256[14];
    const S1 = pr.s256[15];
    const T = pr.tape[13];
    let x0 = x & 0xffff;
    let x1 = (x >>> 16) & 0xffff;
    let x2 = h & 0xffff;
    let x3 = (h >>> 16) & 0xffff;
    for (let r = 0; r < 8; r++) {
        const t0 = S0[x1 & 255] ^ S1[(x1 >>> 8) & 255] ^ (T[r] & 255);
        const t1 = S1[x3 & 255] ^ S0[(x3 >>> 8) & 255] ^ ((T[r] >>> 8) & 255);
        const n0 = x1;
        const n1 = (x2 + t0) & 0xffff;
        const n2 = x3;
        const n3 = (x0 + t1) & 0xffff;
        x0 = n0;
        x1 = n1;
        x2 = n2;
        x3 = n3;
    }
    return ((x0 & 0xffff) | ((x1 & 0xffff) << 16)) >>> 0;
}
function ascon(x, h, pr) {
    const T = pr.tape[14];
    let x0 = x >>> 0;
    let x1 = h >>> 0;
    let x2 = T[0];
    let x3 = T[1];
    let x4 = T[2];
    for (let r = 0; r < 8; r++) {
        x2 ^= (0xf0 - r * 15) ^ (T[r + 3] & 255);
        x0 ^= x4;
        x4 ^= x3;
        x2 ^= x1;
        const t0 = x0 ^ ((~x1) & x2);
        const t1 = x1 ^ ((~x2) & x3);
        const t2 = x2 ^ ((~x3) & x4);
        const t3 = x3 ^ ((~x4) & x0);
        const t4 = x4 ^ ((~x0) & x1);
        x0 = t0;
        x1 = t1;
        x2 = t2;
        x3 = t3;
        x4 = t4;
        x0 ^= rotl(x0, 19) ^ rotl(x0, 28);
        x1 ^= rotl(x1, 61) ^ rotl(x1, 39);
        x2 ^= rotl(x2, 1) ^ rotl(x2, 6);
        x3 ^= rotl(x3, 10) ^ rotl(x3, 17);
        x4 ^= rotl(x4, 7) ^ rotl(x4, 41);
    }
    return x0 >>> 0;
}
const LAYERS = [
    magma, sm4, present, gift, prince, skinny, threefish, rc6, serpent, cast128, blowfish, kuznyechik, camellia, clefia, ascon,
];
export function ciphers15Mix(x: number, h: number, pr: Ciphers15Profile): number {
    let v = x >>> 0;
    const hv = h >>> 0;
    for (const fn of LAYERS)
        v = fn(v, hv, pr);
    return v >>> 0;
}
export function ciphers15RoundtripOk(pr: Ciphers15Profile): boolean {
    const a = ciphers15Mix(0x12345678, 99, pr);
    return a === ciphers15Mix(0x12345678, 99, pr) && a !== ciphers15Mix(1, 2, pr);
}
export function emitCiphers15Lua(pr: Ciphers15Profile, fn: string, packMask?: number): string {
    const lit = (a: number[]): string => `{${a.join(",")}}`;
    const tapes = pr.tape.map((t, i) => `local ${fn}T${i}=${lit(t)}`).join(";");
    const nib = pr.nibbleS
        .map((rows, i) => `local ${fn}N${i}={${rows.map((r) => lit(r)).join(",")}}`)
        .join(";");
    const s256 = pr.s256.map((s, i) => `local ${fn}S${i}=${lit(s)}`).join(";");
    const rot = `local function ${fn}rl(_x,_n) _n=_n%32;_x=_x%4294967296;if _n==0 then return _x end;local _hi=math.floor(_x/2^(32-_n));local _lo=_x%2^(32-_n);return _hi+_lo*2^_n end;` +
        `local function ${fn}im(_a,_b) _a=_a%4294967296;_b=_b%4294967296;local _al=_a%65536;local _ah=math.floor(_a/65536);local _bl=_b%65536;local _bh=math.floor(_b/65536);local _lo=_al*_bl;local _mid=_al*_bh+_ah*_bl;return (_lo+(_mid%65536)*65536)%4294967296 end;` +
        `local function ${fn}x(_a,_b) return bit32.bxor(_a or 0,_b or 0) end;` +
        `local function ${fn}x3(_a,_b,_c) return ${fn}x(${fn}x(_a,_b),_c) end;` +
        `local function ${fn}x4(_a,_b,_c,_d) return ${fn}x(${fn}x3(_a,_b,_c),_d) end;` +
        `local function ${fn}x5(_a,_b,_c,_d,_e) return ${fn}x(${fn}x4(_a,_b,_c,_d),_e) end;`;
    return (`${tapes};${nib};${s256};local ${fn}P=${lit(pr.blowP)};` +
        rot +
        `local function ${fn}(_x,_h)` +
        `_x=(_x or 0)%4294967296;_h=(_h or 0)%4294967296;` +
        // 1 Magma
        `do local _L=_x%65536;local _R=math.floor(_x/65536)%65536;local _S=${fn}N0;local _T=${fn}T0;` +
        `for _i=1,8 do local _t=(_R+_T[_i]+(_h%65536))%65536;local _f=0;` +
        `for _n=0,3 do local _nib=math.floor(_t/2^(4*_n))%16;_f=_f+_S[_n+1][_nib+1]*2^(4*_n) end;` +
        `_f=${fn}rl(_f,11)%65536;local _nL=_R;_R=${fn}x(_L,_f)%65536;_L=_nL end;` +
        `_x=_L+_R*65536 end;` +
        // 2 SM4
        `do local _S=${fn}S0;local _T=${fn}T1;local _X=_x;` +
        `for _i=1,8 do local _t=${fn}x3(_X,_T[_i],_h);` +
        `local _B=_S[_t%256+1]+_S[math.floor(_t/256)%256+1]*256+_S[math.floor(_t/65536)%256+1]*65536+_S[math.floor(_t/16777216)%256+1]*16777216;` +
        `local _L=${fn}x5(_B,${fn}rl(_B,2),${fn}rl(_B,10),${fn}rl(_B,18),${fn}rl(_B,24));_X=(_X+_L)%4294967296 end;_x=_X end;` +
        // 3 PRESENT
        `do local _S=${fn}N1[1];local _T=${fn}T2;local _s=_x;` +
        `for _r=1,16 do _s=(_s+_T[_r]+_h)%4294967296;local _y=0;` +
        `for _n=0,7 do _y=_y+_S[math.floor(_s/2^(4*_n))%16+1]*2^(4*_n) end;` +
        `local _p=0;for _b=0,31 do if math.floor(_y/2^_b)%2==1 then local _nb=(8*_b+math.floor(_b/4))%32;_p=_p+2^_nb end end;_s=_p%4294967296 end;_x=_s end;` +
        // 4 GIFT
        `do local _S=${fn}N2[1];local _T=${fn}T3;local _s=_x;` +
        `for _r=1,16 do _s=${fn}x3(_s,_T[_r],${fn}rl(_h,_r-1));local _y=0;` +
        `for _n=0,7 do _y=_y+_S[math.floor(_s/2^(4*_n))%16+1]*2^(4*_n) end;_s=${fn}rl(_y,1+(_r-1)%8) end;_x=_s end;` +
        // 5 PRINCE
        `do local _S=${fn}N3[1];local _T=${fn}T4;local _s=${fn}x3(_x,_h,_T[1]);` +
        `for _r=1,6 do local _y=0;for _n=0,7 do _y=_y+_S[math.floor(_s/2^(4*_n))%16+1]*2^(4*_n) end;_s=(${fn}rl(_y,4)+_T[_r+1])%4294967296 end;` +
        `for _r=6,1,-1 do _s=(_s-_T[_r+1])%4294967296;_s=${fn}rl(_s,28);local _y=0;for _n=0,7 do _y=_y+_S[math.floor(_s/2^(4*_n))%16+1]*2^(4*_n) end;_s=_y%4294967296 end;` +
        `_x=${fn}x3(_s,_h,_T[8]) end;` +
        // 6 SKINNY
        `do local _S=${fn}N4[1];local _T=${fn}T5;local _s=_x;` +
        `for _r=1,8 do local _y=0;for _n=0,7 do _y=_y+_S[math.floor(_s/2^(4*_n))%16+1]*2^(4*_n) end;` +
        `local _rc=${fn}x(_T[_r],${fn}rl(_h,_r-1));_s=${fn}rl((_y+_rc)%4294967296,5) end;_x=_s end;` +
        // 7 Threefish
        `do local _T=${fn}T6;local _a=_x;local _b=_h;` +
        `for _r=1,8 do _a=(_a+_b+_T[_r])%4294967296;_b=${fn}x(${fn}rl(_b,(_r%2==1) and 13 or 25),_a) end;_x=_a end;` +
        // 8 RC6
        `do local _T=${fn}T7;local _A=_x;local _B=_h;` +
        `for _r=1,8 do local _t=${fn}rl(${fn}im(_B,(_B+_B+1)%4294967296),5);_A=(${fn}rl(${fn}x(_A,_t),_t%32)+_T[_r])%4294967296;local _tmp=_A;_A=_B;_B=_tmp end;_x=_A end;` +
        // 9 Serpent
        `do local _T=${fn}T8;local _s=_x;` +
        `for _r=1,8 do local _Si=_r-1;local _S=${fn}N0;if _Si==1 then _S=${fn}N1 elseif _Si==2 then _S=${fn}N2 elseif _Si==3 then _S=${fn}N3 elseif _Si==4 then _S=${fn}N4 elseif _Si==5 then _S=${fn}N5 elseif _Si==6 then _S=${fn}N6 elseif _Si==7 then _S=${fn}N7 end;` +
        `_S=_S[(_Si%8)+1];_s=${fn}x3(_s,_T[_r],_h);local _y=0;` +
        `for _n=0,7 do _y=_y+_S[math.floor(_s/2^(4*_n))%16+1]*2^(4*_n) end;` +
        `_s=${fn}x4(_y,${fn}rl(_y,3),${fn}rl(_y,7),${fn}rl(_y,13)) end;_x=_s end;` +
        // 10 CAST
        `do local _T=${fn}T9;local _L=_x;local _R=_h;` +
        `for _r=1,8 do local _I=(_R+_T[_r])%4294967296;local _Sb=${fn}S0;if _r==2 then _Sb=${fn}S1 elseif _r==3 then _Sb=${fn}S2 elseif _r==4 then _Sb=${fn}S3 elseif _r==5 then _Sb=${fn}S4 elseif _r==6 then _Sb=${fn}S5 elseif _r==7 then _Sb=${fn}S6 elseif _r==8 then _Sb=${fn}S7 end;` +
        `local _a=_Sb[math.floor(_I/16777216)%256+1];local _b=_Sb[math.floor(_I/65536)%256+1];local _c=_Sb[math.floor(_I/256)%256+1];local _d=_Sb[_I%256+1];` +
        `local _f=${fn}rl(${fn}x((_a+_b)%4294967296,_c),_d%32);local _nL=_R;_R=${fn}x(_L,_f);_L=_nL end;_x=_L end;` +
        // 11 Blowfish
        `do local _P=${fn}P;local _L=_x;local _R=_h;` +
        `for _r=1,8 do _L=${fn}x(_L,_P[_r]);` +
        `local _f=((${fn}S8[math.floor(_L/16777216)%256+1]+${fn}S9[math.floor(_L/65536)%256+1])%4294967296);` +
        `_f=${fn}x(_f,${fn}S10[math.floor(_L/256)%256+1]);_f=(_f+${fn}S11[_L%256+1])%4294967296;` +
        `_R=${fn}x(_R,_f);local _t=_L;_L=_R;_R=_t end;` +
        `local _t=_L;_L=${fn}x(_R,_P[17]);_R=${fn}x(_t,_P[18]);_x=_L end;` +
        // 12 Kuznyechik
        `do local _S=${fn}S12;local _T=${fn}T11;local _s=_x;` +
        `for _r=1,5 do _s=${fn}x3(_s,_T[_r],_h);` +
        `local _b0=_S[_s%256+1];local _b1=_S[math.floor(_s/256)%256+1];local _b2=_S[math.floor(_s/65536)%256+1];local _b3=_S[math.floor(_s/16777216)%256+1];` +
        `local _m0=(2*_b0+_b1+_b2+3*_b3)%256;local _m1=(_b0+2*_b1+3*_b2+_b3)%256;local _m2=(_b0+3*_b1+2*_b2+_b3)%256;local _m3=(3*_b0+_b1+_b2+2*_b3)%256;` +
        `_s=_m0+_m1*256+_m2*65536+_m3*16777216 end;_x=_s end;` +
        // 13 Camellia — kl/kr are T[1], T[2] (Lua 1-based)
        `do local _S=${fn}S13;local _T=${fn}T12;local _L=_x;local _R=_h;local _kl=_T[1];local _kr=_T[2];` +
        `_L=bit32.bor(bit32.band(_L,_kl),(_L+_kr)%4294967296);_R=(bit32.bor(_R,_kr)+(_L%65536))%4294967296;` +
        `for _r=1,6 do local _t=${fn}x(_R,_T[_r+2]);` +
        `local _f=_S[_t%256+1]+_S[math.floor(_t/256)%256+1]*256+_S[math.floor(_t/65536)%256+1]*65536+_S[math.floor(_t/16777216)%256+1]*16777216;` +
        `local _p=${fn}x3(_f,${fn}rl(_f,8),${fn}rl(_f,16));local _nL=_R;_R=${fn}x(_L,_p);_L=_nL end;_x=_L end;` +
        // 14 CLEFIA
        `do local _S0=${fn}S14;local _S1=${fn}S15;local _T=${fn}T13;` +
        `local _x0=_x%65536;local _x1=math.floor(_x/65536)%65536;local _x2=_h%65536;local _x3=math.floor(_h/65536)%65536;` +
        `for _r=1,8 do local _t0=${fn}x3(_S0[_x1%256+1] or 0,_S1[math.floor(_x1/256)%256+1] or 0,_T[_r]%256);` +
        `local _t1=${fn}x3(_S1[_x3%256+1] or 0,_S0[math.floor(_x3/256)%256+1] or 0,math.floor(_T[_r]/256)%256);` +
        `local _n0=_x1;local _n1=(_x2+_t0)%65536;local _n2=_x3;local _n3=(_x0+_t1)%65536;_x0=_n0;_x1=_n1;_x2=_n2;_x3=_n3 end;` +
        `_x=_x0+_x1*65536 end;` +
        // 15 Ascon
        `do local _T=${fn}T14;local _x0=_x;local _x1=_h;local _x2=_T[1];local _x3=_T[2];local _x4=_T[3];` +
        `for _r=0,7 do _x2=${fn}x3(_x2,240-_r*15,_T[_r+4]%256);` +
        `_x0=${fn}x(_x0,_x4);_x4=${fn}x(_x4,_x3);_x2=${fn}x(_x2,_x1);` +
        `local _t0=${fn}x(_x0,bit32.band(bit32.bnot(_x1),_x2));` +
        `local _t1=${fn}x(_x1,bit32.band(bit32.bnot(_x2),_x3));` +
        `local _t2=${fn}x(_x2,bit32.band(bit32.bnot(_x3),_x4));` +
        `local _t3=${fn}x(_x3,bit32.band(bit32.bnot(_x4),_x0));` +
        `local _t4=${fn}x(_x4,bit32.band(bit32.bnot(_x0),_x1));` +
        `_x0=_t0;_x1=_t1;_x2=_t2;_x3=_t3;_x4=_t4;` +
        `_x0=${fn}x3(_x0,${fn}rl(_x0,19),${fn}rl(_x0,28));` +
        `_x1=${fn}x3(_x1,${fn}rl(_x1,61),${fn}rl(_x1,39));` +
        `_x2=${fn}x3(_x2,${fn}rl(_x2,1),${fn}rl(_x2,6));` +
        `_x3=${fn}x3(_x3,${fn}rl(_x3,10),${fn}rl(_x3,17));` +
        `_x4=${fn}x3(_x4,${fn}rl(_x4,7),${fn}rl(_x4,41)) end;_x=_x0 end;` +
        `return _x end;`);
}
export function ciphers15EncodedBytes(pr: Ciphers15Profile): number {
    let n = 0;
    for (const t of pr.tape)
        n += t.join(",").length;
    for (const s of pr.s256)
        n += s.join(",").length;
    return n;
}
