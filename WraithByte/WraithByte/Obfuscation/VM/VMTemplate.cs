namespace WraithByte.Obfuscation.VM
{
    public static class VMTemplate
    {
        public static string HeaderTemplate = @"
return (function(Floor, Abs, Sub, Byte, Char, Concat, Type_Fn, Select, Setmetatable, Rawget, Rawequal, Unpack, _rawPack, _rawGetfenv, bit32_lib, _next, _tostring, _tonumber, PCall_Fn, MOD32, HASH_MODULUS, ...)
local TablePack = _rawPack or function(...)
    return { ... };
end;
local GetFEnv = _rawGetfenv or function()
    return _ENV;
end;

local BitXOR, BitBAND, BitBOR, BitNOT, BitLSHIFT, BitRSHIFT;
if bit32_lib then
    BitXOR = bit32_lib.bxor;
    BitBAND = bit32_lib.band;
    BitBOR = bit32_lib.bor;
    BitNOT = bit32_lib.bnot;
    BitLSHIFT = bit32_lib.lshift;
    BitRSHIFT = bit32_lib.rshift;
else
    BitXOR = function(a, b)
        a = a % MOD32; if a < 0 then a = a + MOD32; end;
        b = b % MOD32; if b < 0 then b = b + MOD32; end;
        local res, bitval = 0, 1;
        while a > 0 or b > 0 do
            local ra, rb = a % 2, b % 2;
            if ra ~= rb then res = res + bitval; end;
            a = (a - ra) / 2;
            b = (b - rb) / 2;
            bitval = bitval * 2;
        end;
        return res;
    end;
    BitBAND = function(a, b)
        a = a % MOD32; if a < 0 then a = a + MOD32; end;
        b = b % MOD32; if b < 0 then b = b + MOD32; end;
        local res, bitval = 0, 1;
        while a > 0 and b > 0 do
            local ra, rb = a % 2, b % 2;
            if ra == 1 and rb == 1 then res = res + bitval; end;
            a = (a - ra) / 2;
            b = (b - rb) / 2;
            bitval = bitval * 2;
        end;
        return res;
    end;
    BitBOR = function(a, b)
        a = a % MOD32; if a < 0 then a = a + MOD32; end;
        b = b % MOD32; if b < 0 then b = b + MOD32; end;
        local res, bitval = 0, 1;
        while a > 0 or b > 0 do
            local ra, rb = a % 2, b % 2;
            if ra == 1 or rb == 1 then res = res + bitval; end;
            a = (a - ra) / 2;
            b = (b - rb) / 2;
            bitval = bitval * 2;
        end;
        return res;
    end;
    BitNOT = function(a)
        a = a % MOD32; if a < 0 then a = a + MOD32; end;
        return (MOD32 - 1 - a) % MOD32;
    end;
    BitLSHIFT = function(a, b)
        a = a % MOD32; if a < 0 then a = a + MOD32; end;
        if b >= 32 or b <= -32 then return 0; end;
        if b < 0 then return Floor(a / (2 ^ (-b))); end;
        return (a * (2 ^ b)) % MOD32;
    end;
    BitRSHIFT = function(a, b)
        a = a % MOD32; if a < 0 then a = a + MOD32; end;
        if b >= 32 or b <= -32 then return 0; end;
        if b < 0 then return (a * (2 ^ (-b))) % MOD32; end;
        return Floor(a / (2 ^ b));
    end;
end;

local function u32(x)
    x = x % MOD32;
    if x < 0 then
        x = x + MOD32;
    end;
    return x;
end;

local function mul32(a, b)
    a, b = u32(a), u32(b);
    local aLow, bLow = a % 65536, b % 65536;
    local aHigh, bHigh = Floor(a / 65536), Floor(b / 65536);
    return u32(aLow * bLow + ((aHigh * bLow + aLow * bHigh) % 65536) * 65536);
end;

local function lcg(x, multiplier, increment)
    return u32(mul32(x, multiplier) + u32(increment));
end;

local function xorThenLcg(a, b, multiplier, increment)
    return lcg(BitXOR(a % MOD32, b % MOD32), multiplier, increment);
end;

local function seedMix(seed, salt, multiplier, increment, saltOffset, shift)
    local x = BitXOR(seed % MOD32, (salt + saltOffset) % MOD32);
    x = lcg(x, multiplier, increment);
    return BitXOR(x, BitRSHIFT(x, shift)) % MOD32;
end;

local function setPath(root, path, value)
    local node = root;
    for i = 1, #path - 1 do
        local nextNode = node[path[i]];
        if nextNode == nil then
            nextNode = {};
            node[path[i]] = nextNode;
        end;
        node = nextNode;
    end;
    node[path[#path]] = value;
end;

local function newReader(bytes)
    return { bytes, 1, #bytes, false };
end;

local function readByte(reader)
    local position = reader[2];
    if position > reader[3] then
        reader[4] = true;
        return 0;
    end;
    reader[2] = position + 1;
    return Byte(reader[1], position);
end;

local function readVarint(reader)
    local value, scale = 0, 1;
    while true do
        local b = readByte(reader);
        value = value + (b % 128) * scale;
        if b < 128 then
            return value;
        end;
        scale = scale * 128;
    end;
end;

local function readUInt32(reader)
    local b1 = readByte(reader);
    local b2 = readByte(reader);
    local b3 = readByte(reader);
    local b4 = readByte(reader);
    return b1 + b2 * 256 + b3 * 65536 + b4 * 16777216;
end;

local function readInt32(reader)
    local v = readUInt32(reader);
    if v >= 2147483648 then
        return v - MOD32;
    end;
    return v;
end;

local function readDouble(reader)
    local b1 = readByte(reader);
    local b2 = readByte(reader);
    local b3 = readByte(reader);
    local b4 = readByte(reader);
    local b5 = readByte(reader);
    local b6 = readByte(reader);
    local b7 = readByte(reader);
    local b8 = readByte(reader);
    local sign = (b8 >= 128) and -1 or 1;
    local exp = (b8 % 128) * 16 + Floor(b7 / 16);
    local mant = ((((((b7 % 16) * 256 + b6) * 256 + b5) * 256 + b4) * 256 + b3) * 256 + b2) * 256 + b1;
    if exp == 0 then
        if mant == 0 then
            return sign == -1 and -0.0 or 0.0;
        end;
        return sign * (mant / 4503599627370496) * (2 ^ -1022);
    elseif exp == 2047 then
        if mant == 0 then
            return sign * (1 / 0);
        end;
        return 0 / 0;
    end;
    return sign * (1 + mant / 4503599627370496) * (2 ^ (exp - 1023));
end;

local function readBytesStr(reader, len)
    if len <= 0 then
        return '';
    end;
    local p = reader[2];
    if p + len - 1 > reader[3] then
        reader[4] = true;
        reader[2] = reader[3] + 1;
        return '';
    end;
    reader[2] = p + len;
    return Sub(reader[1], p, p + len - 1);
end;

local function payloadHash(data)
    local weight = 1;
    local size = #data;
    local hash = 1;
    local position = 1;
    while position + 7 <= size do
        local b1, b2, b3, b4, b5, b6, b7, b8 = Byte(data, position, position + 7);
        if weight <= 244 then
            hash = (
                hash
                + b1 * weight
                + b2 * (weight + 1)
                + b3 * (weight + 2)
                + b4 * (weight + 3)
                + b5 * (weight + 4)
                + b6 * (weight + 5)
                + b7 * (weight + 6)
                + b8 * (weight + 7)
            ) % HASH_MODULUS;
        else
            hash = (
                hash
                + b1 * weight
                + b2 * (weight % 251 + 1)
                + b3 * ((weight + 1) % 251 + 1)
                + b4 * ((weight + 2) % 251 + 1)
                + b5 * ((weight + 3) % 251 + 1)
                + b6 * ((weight + 4) % 251 + 1)
                + b7 * ((weight + 5) % 251 + 1)
                + b8 * ((weight + 6) % 251 + 1)
            ) % HASH_MODULUS;
        end;
        weight = weight + 8;
        if weight > 251 then
            weight = weight - 251;
        end;
        position = position + 8;
    end;
    while position <= size do
        hash = (hash + Byte(data, position) * weight) % HASH_MODULUS;
        weight = weight + 1;
        if weight > 251 then
            weight = 1;
        end;
        position = position + 1;
    end;
    return hash;
end;

local function decodeIbpChunk(reader, method, transform, length)
    local out = {};
    if method == 0 then
        for i = 1, length do
            out[i] = readByte(reader);
        end;
    elseif method == 1 then
        local compLen = readVarint(reader);
        local compEnd = reader[2] + compLen;
        if compEnd - 1 > reader[3] then
            reader[4] = true;
            return nil;
        end;
        local outLen = 0;
        while reader[2] < compEnd do
            local mask = readByte(reader);
            for bit = 0, 7 do
                if reader[2] >= compEnd then
                    break;
                end;
                local flag = Floor(mask / (2 ^ bit)) % 2;
                if flag == 1 then
                    local dist = readByte(reader);
                    local mlen = readByte(reader) + 3;
                    for _ = 1, mlen do
                        outLen = outLen + 1;
                        out[outLen] = out[outLen - dist];
                    end;
                else
                    outLen = outLen + 1;
                    out[outLen] = readByte(reader);
                end;
            end;
        end;
    else
        return nil;
    end;
    if reader[4] or #out ~= length then
        return nil;
    end;
    if transform == 1 then
        local sym = {};
        for i = 0, 255 do
            sym[i + 1] = i;
        end;
        for i = 1, length do
            local idx = out[i] + 1;
            local val = sym[idx];
            for k = idx, 2, -1 do
                sym[k] = sym[k - 1];
            end;
            sym[1] = val;
            out[i] = val;
        end;
    end;
    local parts = {};
    local i = 1;
    while i <= length do
        local j = i + 4095;
        if j > length then
            j = length;
        end;
        parts[#parts + 1] = Char(Unpack(out, i, j));
        i = j + 1;
    end;
    return Concat(parts);
end;

local function verifyPayloadContainer(container, decodeChunk)
    local reader = newReader(container);
    if readByte(reader) ~= 73 or readByte(reader) ~= 66 or readByte(reader) ~= 80 or readByte(reader) ~= 7 then
        return '';
    end;
    local totalLength = readVarint(reader);
    local chunkCount = readVarint(reader);
    local chunks = {};
    for _ = 1, chunkCount do
        local method = readByte(reader);
        local transform = readByte(reader);
        local length = readVarint(reader);
        local storedHash = readVarint(reader);
        local data = decodeChunk(reader, method, transform, length);
        if data == nil then
            return nil;
        end;
        if #data ~= length or payloadHash(data) ~= storedHash then
            return '';
        end;
        chunks[#chunks + 1] = data;
    end;
    local payload = Concat(chunks);
    if #payload ~= totalLength or reader[4] or reader[2] ~= reader[3] + 1 then
        return '';
    end;
    return payload;
end;

local function prototypeStreamAccepted(reader)
    if reader == nil or reader[4] or reader[2] ~= reader[3] + 1 then
        return false;
    end;
    return true;
end;

local function sealFields(options)
    local p = options[1];
    local seed = options[2] or p[1];
    local salt = options[3];
    local base = options[4];
    local step = p[9] or 1;
    local mode = p[8] or 0;

    local tokenLeft = seedMix(seed, salt, p[2], p[3], p[4], p[5]);
    local tokenRight = (base + salt + seed) % MOD32;
    if mode == 1 then
        tokenRight = (tokenRight + step + ((salt + 1) * 17) + (seed % 257)) % MOD32;
    elseif mode == 2 then
        tokenLeft = BitXOR((tokenLeft + step + (seed % 65521)) % MOD32, (salt + base + step) % MOD32);
    end;
    local token = BitXOR(tokenLeft, tokenRight) % MOD32;

    local handle = {};
    local unpacked = false;
    local cached;

    local function unpackFields(caller, presentedToken)
        if caller == handle and unpacked then
            return Unpack(cached, 1, 18);
        end;
        if caller ~= handle or presentedToken ~= token then
            return options[7]();
        end;
        cached = TablePack(options[8]());
        unpacked = true;
        setPath(handle, options[6], nil);
        return Unpack(cached, 1, 18);
    end;

    setPath(handle, { 34, 122 }, salt);
    setPath(handle, options[5], unpackFields);
    setPath(handle, options[6], token);
    return handle;
end;

local function openSealedFields(handle, unpackPath, tokenPath)
    local unpackFn, token = handle, handle;
    for _i = 1, #unpackPath do
        unpackFn = unpackFn[unpackPath[_i]];
    end;
    for _i = 1, #tokenPath do
        token = token[tokenPath[_i]];
    end;
    return unpackFn(handle, token);
end;

local DEFAULT_UNPACK_PATH = __WB_UNPACK_PATH__;
local DEFAULT_TOKEN_PATH = __WB_TOKEN_PATH__;
local BUILD_SEED = __WB_BUILD_SEED__;
local LCG_PARAMS = __WB_LCG_PARAMS__;
local WIDE_KIND = __WB_WIDE_KIND__;
local MAIN_SALT = __WB_MAIN_SALT__;
local MAIN_BASE = __WB_MAIN_BASE__;
local CONST_BOX_MAGIC = __WB_CONST_BOX_MAGIC__;
local FNV_OFFSET = __WB_FNV_OFFSET__;
local FNV_PRIME = __WB_FNV_PRIME__;
local CX_MUL = __WB_CX_MUL__;
local CX_ADD = __WB_CX_ADD__;
local CX_RESET = __WB_CX_RESET__;
local Perm = __WB_PERM_TABLE__;
local Cache = {};
local PersistentStacks = {};
local VMInternal = {};

local function packReturns(...)
    return { ... }, Select('#', ...);
end;

local function rotationOffset(vm, value)
    local offset = 2;
    if value ~= nil and Rawequal(value, value) then
        offset = vm[8][value];
        if offset == nil then
            vm[9][value] = true;
            offset = vm[8][next(vm[9], value)] or 2;
            vm[9][value] = nil;
        end;
    end;
    vm[7] = vm[6][vm[7]];
    return (offset - 2 + vm[7] - 2) % 5 + 2;
end;

local function shiftUp(list, count, offset)
    if offset ~= 0 then
        for i = count, 1, -1 do
            list[i + offset] = list[i];
            list[i] = nil;
        end;
    end;
end;

local function resolveCell(cell)
    if cell ~= nil and cell[1] ~= false and cell[2] ~= nil then
        local first, second, third = cell[1], cell[2], cell[3];
        if (first == 0 or first == 1) and third ~= nil then
            return second[third];
        end;
        return first[second];
    end;
    return cell;
end;

local function VMDecryptor(b32, ip, ma, rg, sm, st, tb, ty)
    local bxorFn = BitXOR;
    local byteFn = st.byte;
    local charFn = st.char;
    local concatFn = tb.concat;
    local floorFn = ma.floor;
    -- Per-build XorShift32 LRL triplet
    local XS_A = __WB_XS_SH1__;
    local XS_B = __WB_XS_SH2__;
    local XS_C = __WB_XS_SH3__;
    -- Per-build LCG parameters
    local LCGA_MUL = __WB_LCG_A_MUL__;
    local LCGA_INC = __WB_LCG_A_INC__;
    local LCGB_MUL = __WB_LCG_B_MUL__;
    local LCGB_INC = __WB_LCG_B_INC__;
    -- Per-build state init constants
    local SI_A = __WB_SI_A__;
    local SI_B = __WB_SI_B__;
    local SI_C = __WB_SI_C__;
    -- Per-build FNV secondary constant
    local FNV2 = __WB_FNV2__;
    -- Per-build key byte divisors for modes 0-7
    local KD = { __WB_KD0__, __WB_KD1__, __WB_KD2__, __WB_KD3__, __WB_KD4__, __WB_KD5__, __WB_KD6__, __WB_KD7__ };

    local function xs32(x)
        if x == 0 then x = 1; end;
        x = bxorFn(x, BitLSHIFT(x, XS_A));
        x = bxorFn(x, BitRSHIFT(x, XS_B));
        x = bxorFn(x, BitLSHIFT(x, XS_C));
        return u32(x);
    end;

    local function lcgA(x) return u32(mul32(x, LCGA_MUL) + LCGA_INC); end;
    local function lcgB(x) return u32(mul32(x, LCGB_MUL) + LCGB_INC); end;

    return function(chunkId, constIdx, cipher, flags, extraSalt)
        local n = #cipher;
        if n == 0 then return ''; end;
        -- Bits 5-7 select one of 8 cipher modes
        local modeBits = floorFn(flags / 32) % 8;
        local fnv = FNV_OFFSET;
        fnv = mul32(bxorFn(fnv, u32(chunkId)), FNV_PRIME);
        fnv = mul32(bxorFn(fnv, u32(constIdx)), FNV_PRIME);
        fnv = mul32(bxorFn(fnv, u32(BUILD_SEED + 1)), FNV_PRIME);
        fnv = mul32(bxorFn(fnv, u32(extraSalt)), FNV_PRIME);
        fnv = mul32(bxorFn(fnv, u32(flags)), FNV_PRIME);

        local baseState = u32(mul32(u32(chunkId), SI_A) + mul32(u32(constIdx), SI_B) + mul32(u32(BUILD_SEED), SI_C) + u32(extraSalt));
        local state = bxorFn(baseState, fnv);
        if state == 0 then state = 1; end;

        local kd = KD[modeBits + 1];
        local out = {};
        for i = 1, n do
            state = bxorFn(state, fnv);
            if modeBits == 0 then
                state = xs32(state);
            elseif modeBits == 1 then
                state = lcgA(state);
            elseif modeBits == 2 then
                state = lcgB(state);
            elseif modeBits == 3 then
                state = xs32(lcgA(state));
            elseif modeBits == 4 then
                state = xs32(lcgB(state));
            elseif modeBits == 5 then
                state = xs32(xs32(state));
            elseif modeBits == 6 then
                state = lcgB(lcgA(state));
            else
                state = xs32(lcgA(xs32(state)));
            end;
            local keyByte = floorFn(state / kd) % 256;
            fnv = mul32(bxorFn(fnv, u32(keyByte + i)), FNV_PRIME);
            fnv = bxorFn(fnv, FNV2);
            out[i] = bxorFn(byteFn(cipher, i), keyByte);
        end;

        local parts = {};
        local pos = 1;
        while pos <= n do
            local j = pos + 4095;
            if j > n then j = n; end;
            parts[#parts + 1] = charFn(Unpack(out, pos, j));
            pos = j + 1;
        end;
        return concatFn(parts);
    end;
end;

local function decodeAscii85Noise(str)
    local out = {};
    local outLen = 0;
    local g = 0;
    local acc = 0;
    local n = #str;
    for i = 1, n do
        local b = Byte(str, i);
        if b >= 33 and b <= 117 then
            acc = acc * 85 + (b - 33);
            g = g + 1;
            if g == 5 then
                out[outLen + 1] = Floor(acc / 16777216) % 256;
                out[outLen + 2] = Floor(acc / 65536) % 256;
                out[outLen + 3] = Floor(acc / 256) % 256;
                out[outLen + 4] = acc % 256;
                outLen = outLen + 4;
                g = 0;
                acc = 0;
            end;
        end;
    end;
    if g >= 2 then
        for _ = g + 1, 5 do
            acc = acc * 85 + 84;
        end;
        if g >= 2 then
            outLen = outLen + 1;
            out[outLen] = Floor(acc / 16777216) % 256;
        end;
        if g >= 3 then
            outLen = outLen + 1;
            out[outLen] = Floor(acc / 65536) % 256;
        end;
        if g >= 4 then
            outLen = outLen + 1;
            out[outLen] = Floor(acc / 256) % 256;
        end;
    end;
    return out;
end;

local function decryptRollingCx(raw)
    if #raw < 2 then
        return '';
    end;
    local st = raw[1];
    if st == 0 then
        st = CX_RESET;
    end;
    local out = {};
    local n = #raw - 1;
    for i = 1, n do
        if st == 0 then
            st = CX_RESET;
        end;
        local cb = raw[i + 1];
        out[i] = (cb - st) % 256;
        st = (st * CX_MUL + CX_ADD + cb) % 256;
    end;
    local parts = {};
    local pos = 1;
    while pos <= n do
        local j = pos + 4095;
        if j > n then j = n; end;
        parts[#parts + 1] = Char(Unpack(out, pos, j));
        pos = j + 1;
    end;
    return Concat(parts);
end;

local function readColumn(r, count)
    local col = {};
    for i = 1, count do
        local tag = readByte(r);
        if tag == 0 then
        elseif tag < 255 then
            col[i] = tag - 1;
        else
            col[i] = readInt32(r);
        end;
    end;
    return col;
end;

local function decodeChunkSealed(r, decryptFn, saltOffset)
    local upvalsCount = readByte(r);
    local paramsCount = readByte(r);
    local varargFlag = readByte(r);
    local stackSize = readByte(r);

    local constCount = readUInt32(r);
    local consts = {};
    for i = 1, constCount do
        local tag = readByte(r);
        if tag == 1 then
            consts[i] = (readByte(r) ~= 0);
        elseif tag == 2 then
            consts[i] = readDouble(r);
        elseif tag == 3 then
            local slen = readUInt32(r);
            consts[i] = readBytesStr(r, slen);
        elseif tag == 5 then
            local cid = readUInt32(r);
            local cidx = readUInt32(r);
            local flags = readUInt32(r);
            local salt = readUInt32(r);
            local clen = readUInt32(r);
            local cipher = readBytesStr(r, clen);
            if decryptFn ~= nil then
                consts[i] = decryptFn(cid, cidx, cipher, flags, salt);
            else
                consts[i] = { cipher, flags, salt, CONST_BOX_MAGIC, cid, cidx };
            end;
        else
            consts[i] = nil;
        end;
    end;

    local instCount = readUInt32(r);
    local colEnum = readColumn(r, instCount);
    local colA = readColumn(r, instCount);
    local colB = readColumn(r, instCount);
    local colC = readColumn(r, instCount);
    local colBx = readColumn(r, instCount);
    local colE = readColumn(r, instCount);
    local colF = readColumn(r, instCount);
    local colData = readColumn(r, instCount);

    local code = {
        [Perm[1]] = colEnum,
        [Perm[2]] = colA,
        [Perm[3]] = colB,
        [Perm[4]] = colC,
        [Perm[5]] = colBx,
        [Perm[6]] = colE,
        [Perm[7]] = colF,
        [Perm[8]] = colData,
    };

    return sealFields({
        LCG_PARAMS,
        BUILD_SEED,
        (MAIN_SALT + (saltOffset or 0)) % MOD32,
        MAIN_BASE,
        DEFAULT_UNPACK_PATH,
        DEFAULT_TOKEN_PATH,
        function()
            return 0, 0, 0, 2, {}, 0, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, 0, 0;
        end,
        function()
            return upvalsCount, paramsCount, varargFlag, stackSize, consts, instCount,
                   colEnum, colA, colB, colC, colBx, colE, colF, colData, code, Perm, BUILD_SEED, saltOffset or 0;
        end,
    });
end;

local ClosureFactory;

local function newClosureFactory(vm)
    local P = vm[2];
    local built, captureCounts, siteCache, layoutKeys = {}, {}, {}, {};

    return function(childIndex, pc, opcode, frameRegs, cells, parentUvBase, lupvals, env)
        local site = vm[4][childIndex];
        if site == nil then
            return nil;
        end;
        local needsFrame = (site[-1] == 1);
        if needsFrame and frameRegs == nil then
            return nil;
        end;

        local cache = siteCache[childIndex];
        local knownSite = (cache ~= nil and cache[pc] == opcode);
        if not knownSite then
            for i = 1, #site do
                if site[i] == pc then
                    knownSite = true;
                    if cache == nil then
                        cache = {};
                        siteCache[childIndex] = cache;
                    end;
                    cache[pc] = opcode;
                    break;
                end;
            end;
        end;
        if not knownSite then
            return nil;
        end;

        local handle = built[childIndex];
        local descriptor = site[0];
        if handle == nil then
            for segmentIndex = 1, #vm[5] do
                local segment = vm[5][segmentIndex];
                if segment ~= nil then
                    local kind = segment[8] or 0;
                    local span = (kind == vm[3]) and (segment[4] or 0) or (segment[5] or 0);
                    local first = segment[1] or 0;
                    local slot = childIndex - first;
                    if slot >= 1 and slot <= span then
                        local packedA = segment[2][slot];
                        local packedB = segment[3][slot];
                        local checksum = segment[4][slot];
                        local blob = segment[6];
                        local stride = segment[7];
                        local mixed = packedA - packedB * stride;
                        local count = descriptor[1];
                        local segmentSalt = segment[9];

                        local siteKey = lcg(BitXOR((pc + childIndex) % MOD32, opcode % MOD32), P[6], P[7]);
                        local prototypeKey = xorThenLcg(vm[1], (checksum + childIndex + siteKey) % MOD32, P[6], P[7]);
                        local layoutHash = lcg(BitXOR(prototypeKey, count), P[2], P[3]);
                        for i = 1, count do
                            layoutHash = lcg(BitXOR(layoutHash, (descriptor[i + 1] + i) % MOD32), P[4], P[9]);
                        end;
                        local layoutKey = lcg(BitXOR(layoutHash, siteKey), P[2], P[3]);
                        local frameKey = needsFrame and lcg(childIndex, P[2], P[3]) or 0;
                        for i = 1, count do
                            descriptor[i + 1] = (
                                descriptor[i + 1]
                                - (needsFrame and lcg(i, P[9], frameKey) or 0)
                                + lcg(i, P[9], layoutKey)
                            ) % MOD32;
                        end;

                        local lastFromFrame, lastBoxed, lastIndex, hasLast = false, false, 0, false;
                        if count > 0 then
                            local last = (descriptor[count + 1] - lcg(count, P[9], layoutKey)) % MOD32;
                            local low = last % 2;
                            local mid = ((last - low) / 2) % 2;
                            lastBoxed = (mid == 0);
                            hasLast = true;
                            lastFromFrame = (low == 1);
                            lastIndex = (last - low - mid * 2) / 4;
                        end;

                        local prototype;
                        local currentCaller = {};
                        local function openPrototype(callerToken)
                            if callerToken == nil or not Rawequal(callerToken, currentCaller) then
                                return nil;
                            end;
                            if prototype == nil then
                                if ((mixed + packedB + slot + segmentSalt) % MOD32) ~= checksum then
                                    return nil;
                                end;
                                local offset = mixed;
                                local blobLen = #blob;
                                if offset < 1 or offset + 3 > blobLen then
                                    return nil;
                                end;
                                local k = prototypeKey;
                                local l0 = lcg(k, P[2], P[3]); local b0 = BitXOR(Byte(blob, offset), Floor(l0 / 65536) % 256);
                                local l1 = lcg(l0, P[2], P[3]); local b1 = BitXOR(Byte(blob, offset + 1), Floor(l1 / 65536) % 256);
                                local l2 = lcg(l1, P[2], P[3]); local b2 = BitXOR(Byte(blob, offset + 2), Floor(l2 / 65536) % 256);
                                local l3 = lcg(l2, P[2], P[3]); local b3 = BitXOR(Byte(blob, offset + 3), Floor(l3 / 65536) % 256);
                                k = l3;
                                local childLen = b0 + b1 * 256 + b2 * 65536 + b3 * 16777216;
                                if offset + 3 + childLen > blobLen then
                                    return nil;
                                end;
                                local cparts, batch, bn = {}, {}, 0;
                                for bi = 1, childLen do
                                    k = lcg(k, P[2], P[3]);
                                    local kb = Floor(k / 65536) % 256;
                                    bn = bn + 1;
                                    batch[bn] = BitXOR(Byte(blob, offset + 3 + bi), kb);
                                    if bn == 4096 then
                                        cparts[#cparts + 1] = Char(Unpack(batch, 1, bn));
                                        bn = 0;
                                    end;
                                end;
                                if bn > 0 then
                                    cparts[#cparts + 1] = Char(Unpack(batch, 1, bn));
                                end;
                                local cr = newReader(Concat(cparts));
                                local decFn = VMInternal[28323167];
                                local ch = decodeChunkSealed(cr, decFn, slot);
                                if not prototypeStreamAccepted(cr) then
                                    return nil;
                                end;
                                prototype = ch;
                            end;
                            return prototype;
                        end;

                        handle = openPrototype(currentCaller);
                        currentCaller = nil;
                        if handle == nil then
                            return nil;
                        end;
                        built[childIndex] = handle;
                        captureCounts[childIndex] = count;
                        layoutKeys[childIndex] = layoutKey;
                        break;
                    end;
                end;
            end;
        end;

        if handle == nil then
            return nil;
        end;

        local count = captureCounts[childIndex] or 0;
        if count == 0 then
            return vm[10](handle, nil, 0, env);
        end;

        local layoutKey = layoutKeys[childIndex];
        local newUpvalues = {};
        local openList = {};
        local openCount = 0;
        for i = 1, count do
            local raw = (descriptor[i + 1] - lcg(i, P[9], layoutKey)) % MOD32;
            local low = raw % 2;
            local mid = ((raw - low) / 2) % 2;
            local idx = (raw - low - mid * 2) / 4;
            if low == 1 then
                local cell = { frameRegs, idx };
                newUpvalues[i] = cell;
                openCount = openCount + 1;
                openList[openCount] = cell;
            elseif mid == 0 then
                newUpvalues[i] = cells[idx + (parentUvBase or 1)];
            else
                newUpvalues[i] = resolveCell(cells[idx + (parentUvBase or 1)]);
            end;
        end;
        if openCount > 0 and lupvals ~= nil then
            lupvals[#lupvals + 1] = openList;
        end;

        local uvOffset = rotationOffset(vm, handle);
        shiftUp(newUpvalues, count, uvOffset);
        return vm[10](handle, newUpvalues, uvOffset + 1, env);
    end;
end;

local rawDecoded = decodeAscii85Noise([=======[__WB_BYTECODE__]=======]);
local verifiedContainer = decryptRollingCx(rawDecoded);
local verifiedPayload = verifyPayloadContainer(verifiedContainer, decodeIbpChunk);
if verifiedPayload == nil or verifiedPayload == '' then
    local bomb = { { 1 } };
    for _ = 1, 37 do
        for _ = 1, 9000000000 do
            bomb[#bomb + 1] = { bomb, bomb };
        end;
    end;
end;

local pReader = newReader(verifiedPayload);
local payloadSeed = readUInt32(pReader);
if payloadSeed ~= BUILD_SEED then
    local bomb = { { 1 } };
    for _ = 1, 37 do
        for _ = 1, 9000000000 do
            bomb[#bomb + 1] = { bomb, bomb };
        end;
    end;
end;
local childCount = readUInt32(pReader);
local mainLen = readUInt32(pReader);
local mainBytes = readBytesStr(pReader, mainLen);
local mainReader = newReader(mainBytes);
local MainHandle = decodeChunkSealed(mainReader, nil, 0);
if not prototypeStreamAccepted(mainReader) then
    return nil;
end;

local sites = {};
local siteCount = readUInt32(pReader);
for _ = 1, siteCount do
    local cid = readUInt32(pReader);
    local nf = readByte(pReader);
    local dlen = readUInt32(pReader);
    local desc = { dlen };
    for di = 1, dlen do
        desc[di + 1] = readUInt32(pReader);
    end;
    local clen = readUInt32(pReader);
    local entry = { [-1] = nf, [0] = desc };
    for ci = 1, clen do
        entry[ci] = readUInt32(pReader);
    end;
    sites[cid] = entry;
end;

local segments = {};
local segCount = readUInt32(pReader);
for si = 1, segCount do
    local first = readUInt32(pReader);
    local kind = readUInt32(pReader);
    local span = readUInt32(pReader);
    local stride = readUInt32(pReader);
    local segSalt = readUInt32(pReader);
    local pA, pB, chk = {}, {}, {};
    for k = 1, span do pA[k] = readUInt32(pReader); end;
    for k = 1, span do pB[k] = readUInt32(pReader); end;
    for k = 1, span do chk[k] = readUInt32(pReader); end;
    local blen = readUInt32(pReader);
    local blob = readBytesStr(pReader, blen);
    segments[si] = {
        [1] = first,
        [2] = pA,
        [3] = pB,
        [4] = chk,
        [5] = span,
        [6] = blob,
        [7] = stride,
        [8] = kind,
        [9] = segSalt,
    };
end;
if not prototypeStreamAccepted(pReader) then
    return nil;
end;
";

        public static string CoreDispatcherTemplate = @"
local function InstantiateChunk(SealedHandle, Upvalues, UvBase, Env)
    Upvalues = Upvalues or {};
    local Proto = {};
    local UpvalsCount, Params, VarargFlag, StackSize, __V_CONST__, InstCount,
          __V_CENUM__, __V_CA__, __V_CB__, __V_CC__, __V_CBX__, __V_CE__, __V_CF__, __V_CDATA__, Code =
        openSealedFields(SealedHandle, DEFAULT_UNPACK_PATH, DEFAULT_TOKEN_PATH);
    if __V_CONST__ == nil or not (UpvalsCount and Params and VarargFlag and StackSize and InstCount and __V_CENUM__ and __V_CA__ and __V_CB__ and __V_CC__ and __V_CBX__ and __V_CE__ and __V_CF__ and __V_CDATA__ and Code) then
        return function() end;
    end;

    local function _getInstr(pc)
        return Setmetatable({}, {
            __index = function(_, k)
                local c = Code[k];
                return c and c[pc];
            end,
            __newindex = function(_, k, v)
                local c = Code[k];
                if c then
                    c[pc] = v;
                end;
            end
        });
    end;

    local function _instrTableProxy()
        return Setmetatable({}, {
            __index = function(_, pc)
                return _getInstr(pc);
            end
        });
    end;

    return function(...)
        local __V_LUVS__ = {};
        local __V_STK__ = {};
        local __V_IP__ = 1;
        local __V_TOP__ = -1;
        local Vararg = {};
        local Args = { ... };
        local PCount = Select('#', ...) - 1;
        local Varargsz = PCount - Params + 1;
        if Varargsz < 0 then
            Varargsz = 0;
        end;
        for Idx = 0, PCount do
            if Idx >= Params then
                Vararg[Idx - Params] = Args[Idx + 1];
            else
                __V_STK__[Idx] = Args[Idx + 1];
            end;
        end;

        local __V_PC__;
        local __V_ENUM__;
        while true do
            __V_PC__ = __V_IP__;
            __V_ENUM__ = __V_CENUM__[__V_PC__];
            __WB_DISPATCH_TREE__
            __V_IP__ = __V_IP__ + 1;
        end;
    end;
end;
";

        public static string ExecutionTailTemplate = @"
ClosureFactory = newClosureFactory({
    BUILD_SEED,
    LCG_PARAMS,
    WIDE_KIND,
    sites,
    segments,
    { [2] = 3, [3] = 4, [4] = 5, [5] = 6, [6] = 2 },
    2,
    {},
    { [{}] = true },
    InstantiateChunk,
});
return InstantiateChunk(MainHandle, nil, 0, GetFEnv())(...);
end)(math.floor, math.abs, string.sub, string.byte, string.char, table.concat, type, select, setmetatable, rawget, rawequal, (unpack or table.unpack), (table.pack or false), (getfenv or false), (bit32 or bit or false), next, tostring, tonumber, pcall, 4294967296, 2147483647, ...);
";
    }
}
