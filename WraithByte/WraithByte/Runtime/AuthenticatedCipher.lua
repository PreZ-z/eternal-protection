-- Wraithbyte RFC 8439 runtime. Original implementation; see docs/RESEARCH.md.
-- Luau bit32 + exact 13-bit limbs for Poly1305. No floating-point 64-bit products.
-- Client-side keys remain inspectable. This is not a constant-time implementation guarantee.
local floor, min, byte, char = math.floor, math.min, string.byte, string.char
local assert, error = assert, error
local sub, rep, concat = string.sub, string.rep, table.concat
local xor, band, bor, rol = bit32.bxor, bit32.band, bit32.bor, bit32.lrotate
local U32, BASE = 4294967296, 8192

local function le32(n)
    return char(n % 256, floor(n / 256) % 256, floor(n / 65536) % 256, floor(n / 16777216) % 256)
end
local function le64(n)
    return le32(n % U32) .. le32(floor(n / U32))
end
local function read32(s, p)
    local a, b, c, d = byte(s, p, p + 3)
    return a + b * 256 + c * 65536 + d * 16777216
end
local function quarter(x, a, b, c, d)
    x[a] = (x[a] + x[b]) % U32; x[d] = rol(xor(x[d], x[a]), 16)
    x[c] = (x[c] + x[d]) % U32; x[b] = rol(xor(x[b], x[c]), 12)
    x[a] = (x[a] + x[b]) % U32; x[d] = rol(xor(x[d], x[a]), 8)
    x[c] = (x[c] + x[d]) % U32; x[b] = rol(xor(x[b], x[c]), 7)
end
local function block(key, nonce, counter)
    assert(#key == 32 and #nonce == 12, 'WB: invalid ChaCha20 key or nonce')
    assert(counter >= 0 and counter < U32 and counter == floor(counter), 'WB: invalid block counter')
    local state = {1634760805, 857760878, 2036477234, 1797285236}
    for i = 1, 8 do state[i + 4] = read32(key, (i - 1) * 4 + 1) end
    state[13] = counter
    state[14], state[15], state[16] = read32(nonce, 1), read32(nonce, 5), read32(nonce, 9)
    local x = {}
    for i = 1, 16 do x[i] = state[i] end
    for _ = 1, 10 do
        quarter(x, 1, 5, 9, 13); quarter(x, 2, 6, 10, 14)
        quarter(x, 3, 7, 11, 15); quarter(x, 4, 8, 12, 16)
        quarter(x, 1, 6, 11, 16); quarter(x, 2, 7, 12, 13)
        quarter(x, 3, 8, 9, 14); quarter(x, 4, 5, 10, 15)
    end
    local out = {}
    for i = 1, 16 do out[i] = le32((x[i] + state[i]) % U32) end
    return concat(out)
end
local function stream(key, nonce, data)
    assert(#data <= 274877906880, 'WB: ChaCha20 counter exhaustion')
    local parts, counter = {}, 1
    for p = 1, #data, 64 do
        local k = block(key, nonce, counter)
        local chunk = {}
        local n = min(64, #data - p + 1)
        for i = 1, n do chunk[i] = char(xor(byte(data, p + i - 1), byte(k, i))) end
        parts[#parts + 1] = concat(chunk)
        counter = counter + 1
    end
    return concat(parts)
end
local function emptyLimbs()
    return {0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
end
local function limbs(bytes)
    local result = emptyLimbs()
    for i = 1, #bytes do
        local bit = (i - 1) * 8
        local j, shift = floor(bit / 13) + 1, bit % 13
        local value = bytes[i] * 2 ^ shift
        result[j] = result[j] + value % BASE
        if j < 10 then result[j + 1] = result[j + 1] + floor(value / BASE) end
    end
    return result
end
local function normalize(h)
    -- Bounds: each convolution sum is below 2^34, hence exact in binary64.
    for _ = 1, 3 do
        local carry = 0
        for i = 1, 10 do
            local value = h[i] + carry
            h[i], carry = value % BASE, floor(value / BASE)
        end
        h[1] = h[1] + carry * 5
    end
    local reduce = h[1] >= 8187
    for i = 2, 10 do if h[i] ~= 8191 then reduce = false end end
    if reduce then
        h[1] = h[1] - 8187
        for i = 2, 10 do h[i] = 0 end
    end
end
local function poly1305(message, key)
    assert(#key == 32, 'WB: invalid Poly1305 key')
    local rbytes = {byte(key, 1, 16)}
    for i = 4, 16, 4 do rbytes[i] = band(rbytes[i], 15) end
    for i = 5, 13, 4 do rbytes[i] = band(rbytes[i], 252) end
    local r, h = limbs(rbytes), emptyLimbs()
    for p = 1, #message, 16 do
        local n = min(16, #message - p + 1)
        local data = {byte(message, p, p + n - 1)}
        data[n + 1] = 1
        local m = limbs(data)
        for i = 1, 10 do h[i] = h[i] + m[i] end
        local product = emptyLimbs()
        for i = 1, 10 do
            local value = 0
            for j = 1, 10 do
                local k = i - j + 1
                if k < 1 then value = value + h[j] * r[k + 10] * 5
                else value = value + h[j] * r[k] end
            end
            product[i] = value
        end
        h = product
        normalize(h)
    end
    normalize(h)
    local tag, carry = {}, 0
    for i = 0, 15 do
        local bit = i * 8
        local j, shift = floor(bit / 13) + 1, bit % 13
        local value = floor(h[j] / 2 ^ shift)
        if j < 10 then value = value + h[j + 1] * 2 ^ (13 - shift) end
        value = value % 256 + byte(key, i + 17) + carry
        tag[i + 1], carry = char(value % 256), floor(value / 256)
    end
    return concat(tag)
end
local function padding(n)
    return rep('\0', (16 - n % 16) % 16)
end
local function tagFor(key, nonce, ciphertext, aad)
    local oneTimeKey = sub(block(key, nonce, 0), 1, 32)
    local data = aad .. padding(#aad) .. ciphertext .. padding(#ciphertext) .. le64(#aad) .. le64(#ciphertext)
    return poly1305(data, oneTimeKey)
end
local function seal(key, nonce, plaintext, aad)
    aad = aad or ''
    local cipher = stream(key, nonce, plaintext)
    return cipher .. tagFor(key, nonce, cipher, aad)
end
local function open(key, nonce, sealed, aad)
    aad = aad or ''
    if #sealed < 16 then error('Wraithbyte integrity check failed: AEAD envelope', 0) end
    local cipher, received = sub(sealed, 1, #sealed - 16), sub(sealed, -16)
    local expected = tagFor(key, nonce, cipher, aad)
    local mismatch = 0
    for i = 1, 16 do mismatch = bor(mismatch, xor(byte(received, i), byte(expected, i))) end
    if mismatch ~= 0 then error('Wraithbyte integrity check failed: AEAD tag', 0) end
    -- Never release unauthenticated plaintext.
    return stream(key, nonce, cipher)
end
return {block = block, poly1305 = poly1305, seal = seal, open = open, le32 = le32}
