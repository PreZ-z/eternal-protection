import json
import struct

from wraithbyte.diversification import VMBDiversificationProfile, WraithDRBG
from wraithbyte.security.crypto import (
    BuildMetadataBlock,
    WraithCipherSpec,
    compute_magic_header_tag,
    shard_encoded_payload,
)
from wraithbyte.serialization import OpaqueRuntimeLayout, encode_encrypted_base85_blob
from wraithbyte.virtualization.vm_b.bytecode import (
    SECTION_PERMUTATIONS_B,
    VMBOp,
    _normalize_const_tags_b,
    derive_vmb_dispatch_topology,
)


class VMBRuntimeGenerator:
    @classmethod
    def generate_luau_runtime(
        cls,
        profile: VMBDiversificationProfile,
        wb1b_blob: bytes,
        layout: OpaqueRuntimeLayout,
        blob_hash: int = 0,
        meta_block: BuildMetadataBlock | None = None,
    ) -> str:
        cspec = layout.cipher_spec or WraithCipherSpec.from_seed(b"WB1B_DEFAULT_SPEC")
        b85_payload, aead_tag = encode_encrypted_base85_blob(
            raw_blob=wb1b_blob,
            initial_key=layout.b85_init_b,
            mult_key=layout.b85_mult_b,
            add_key=layout.b85_add_b,
            fallback_key=layout.b85_fall_b,
            feistel_k1=layout.feistel_k1_b,
            feistel_k2=layout.feistel_k2_b,
            cipher_spec=cspec,
            nonce=layout.duplex_nonce_b,
            domain_tag=layout.duplex_domain_b,
            whiten_init=cspec.b85_whiten_init_b,
            whiten_mult=cspec.b85_whiten_mult_b,
        )

        shard_seed = struct.pack(
            ">II",
            profile.proto_secret_root & 0xFFFFFFFF,
            profile.decoder_guard_seed & 0xFFFFFFFF,
        )
        carriers, recipe, r_iv_b, r_mult_b, r_add_b = shard_encoded_payload(
            encoded=b85_payload,
            spec=cspec,
            seed=shard_seed,
            domain="WB1B_SHARDS_V8",
        )
        first_carrier = carriers[0] if carriers else ""
        other_carriers = ", ".join(json.dumps(c).replace("--", "-\\x2D") for c in carriers[1:])
        first_slot_b = "(_wb_poison == 0 and WB1B_B85 or _wb_str_num)"
        carriers_luau = f"{{ {first_slot_b}, {other_carriers} }}" if other_carriers else f"{{ {first_slot_b} }}"
        recipe_luau = "{" + ",".join(str(v) for v in recipe) + "}"

        pb = layout.proto_b_keys
        t_nil, t_bf, t_bt, t_f64, _t_utf8_raw, t_utf8_recipe, t_i32_zz, t_split_num = _normalize_const_tags_b(
            profile.const_tags
        )
        is_r6 = 1 if profile.varint_radix_bits == 6 else 0
        sec_perm = SECTION_PERMUTATIONS_B[profile.section_order_id % 6]

        exp_epoch = meta_block.epoch_token if meta_block else 0
        exp_feat = meta_block.feature_mask if meta_block else 0
        exp_topo = meta_block.topology_digest if meta_block else 0
        exp_ufold = meta_block.uuid_fold if meta_block else 0
        has_meta = 1 if meta_block is not None else 0
        exp_magic_b_tag = compute_magic_header_tag(cspec.magic_b, cspec.magic_tag_seed_b)
        bh_init = cspec.blob_hash_init
        bh_rot = cspec.blob_hash_rot
        bh_rrot = 32 - bh_rot

        if profile.varint_radix_bits == 6:
            varint_reader_luau = """
    local function read_varint()
        local res = 0
        local mult = 1
        while true do
            local b = bytes[pos]
            if b == nil then return -1 end
            pos += 1
            local chunk = _wb_band(b, 63)
            local exp_p = _wb_lshift(_wb_band(_wb_bxor(chunk, _wb_rshift(chunk, 3)), 1), 7)
            if _wb_band(b, 128) ~= exp_p then
                return -1
            end
            res += chunk * mult
            if _wb_band(b, 64) == 0 then
                return res
            end
            mult *= 64
        end
    end"""
            stream_varint_luau = """
local function vmb_next_varint(st)
    local res = 0
    local mult = 1
    while true do
        local b = vmb_next_u8(st)
        local chunk = _wb_band(b, 63)
        local exp_p = _wb_lshift(_wb_band(_wb_bxor(chunk, _wb_rshift(chunk, 3)), 1), 7)
        if _wb_band(b, 128) ~= exp_p then
            st[16] = true
            st[18] = 0
            return 0
        end
        res += chunk * mult
        if _wb_band(b, 64) == 0 then
            return res
        end
        mult *= 64
        if mult > 1073741824 then
            st[16] = true
            st[18] = 0
            return 0
        end
    end
end"""
        else:
            varint_reader_luau = """
    local function read_varint()
        local res = 0
        local mult = 1
        while true do
            local b = bytes[pos]
            if b == nil then return -1 end
            pos += 1
            res += _wb_band(b, 127) * mult
            if _wb_band(b, 128) == 0 then
                return res
            end
            mult *= 128
        end
    end"""
            stream_varint_luau = """
local function vmb_next_varint(st)
    local res = 0
    local mult = 1
    while true do
        local b = vmb_next_u8(st)
        res += _wb_band(b, 127) * mult
        if _wb_band(b, 128) == 0 then
            return res
        end
        mult *= 128
        if mult > 268435456 then
            st[16] = true
            st[18] = 0
            return 0
        end
    end
end"""

        sec_readers: list[str] = []
        for s_id in sec_perm:
            if s_id == 0:
                sec_readers.append("    if not read_sec_consts() then return nil end")
            elif s_id == 1:
                sec_readers.append("    if not read_sec_upvals() then return nil end")
            elif s_id == 2:
                sec_readers.append("    if not read_sec_cap() then return nil end")
            elif s_id == 3:
                sec_readers.append("    if not read_sec_stream() then return nil end")
        sec_readers_luau = "\n".join(sec_readers)

        hdrbg = WraithDRBG(shard_seed, "VMB_LOKI_HANDLERS_V4")
        htbl_defs = cls._build_closure_table(profile, layout, hdrbg)
        cap_mask_b = (profile.proto_secret_root >> 11) & 0xFFFF
        sl_seed_const = (profile.pool_secret_lo ^ 0x6B4D) & 0xFFFF

        return f"""
local WB1B_B85 = [=======[{first_carrier}]=======]
local VMB_CARRIERS = {carriers_luau}
local VMB_RECIPE = {recipe_luau}
local VMB_PROTOS = {{}}
local VMB_SLICES = {{}}
local VMB_DISPATCH = {{}}
local VMB_DLANE = {{}}
local VMB_HTBL = {{}}
local VMB_HTAG = {{}}
local VMB_FRAG_CT = {{}}
local VMB_FRAG_CACHE = {{}}
local vmb_mat_guard = 0
local vmb_stream_iv = 0

local function vmb_get_frag(fi, poison_v)
    if _wb_poison ~= 0 then
        return _wb_buf_str({{}}, 0)
    end
    local hit = VMB_FRAG_CACHE[fi]
    if hit ~= nil then
        local fbuf, flen, fseed = hit[1], hit[2], hit[3]
        local out_b = {{}}
        for ci = 1, flen do
            local mb = _wb_bru8(fbuf, ci - 1)
            out_b[ci] = _wb_bxor(mb, _wb_band(fseed + ci * 89 + poison_v, 255))
        end
        return _wb_buf_str(out_b, flen)
    end
    local entry = VMB_FRAG_CT[fi]
    if not entry then
        return _wb_buf_str({{}}, 0)
    end
    local pt_arr, ok = _wb_dec_const_env(entry[1], entry[2], fi, _wb_bxor({profile.pool_secret_lo}, poison_v), {profile.pool_secret_hi}, entry[3])
    if not ok then
        local scr = {{}}
        local n_pt = #pt_arr
        for si = 1, n_pt do
            scr[si] = _wb_band(pt_arr[si] + 53 + si * 19, 255)
            pt_arr[si] = 0
        end
        return _wb_buf_str(scr, n_pt)
    end
    local flen = #pt_arr
    local fseed = _wb_band(fi * 109 + 211, 255)
    local fbuf = _wb_bcreate(flen)
    local out_b = {{}}
    for ci = 1, flen do
        local pb = pt_arr[ci]
        out_b[ci] = pb
        _wb_bwu8(fbuf, ci - 1, _wb_bxor(pb, _wb_band(fseed + ci * 89, 255)))
        pt_arr[ci] = 0
    end
    VMB_FRAG_CT[fi] = nil
    VMB_FRAG_CACHE[fi] = {{ fbuf, flen, fseed }}
    return _wb_buf_str(out_b, flen)
end

local function vmb_resolve_const(proto, kidx, eff_lo, eff_hi)
    local raw_k = proto[{pb[9]}]
    local cache_k = proto[{pb[5]}]
    local sentinel = proto[{pb[10]}]
    local cached = cache_k[kidx]
    if cached ~= nil then
        if cached == sentinel then
            return nil
        end
        if _wb_type(cached) == _wb_str_tbl and cached[1] == sentinel then
            local rbuf, scnt = cached[2], cached[3]
            local parts = {{}}
            local pv = _wb_band(eff_lo, 0)
            local rmask = _wb_band(eff_lo + kidx * 227, 65535)
            for si = 0, scnt - 1 do
                local roff = si * 2
                local m_fi = _wb_bru8(rbuf, roff) * 256 + _wb_bru8(rbuf, roff + 1)
                local fi = _wb_bxor(m_fi, _wb_band(rmask + si * 239, 65535))
                parts[si + 1] = vmb_get_frag(fi, pv)
            end
            return _wb_str_join(parts, scnt)
        end
        return cached
    end
    local desc = raw_k[kidx]
    if desc == nil then
        cache_k[kidx] = sentinel
        return nil
    end
    local kind = desc[1]
    if kind == 1 then
        cache_k[kidx] = desc[2]
        raw_k[kidx] = nil
        return desc[2]
    end
    local pid = proto[{pb[0]}]
    if kind == 2 then
        local pt_arr, ok = _wb_dec_const_env(desc[2], pid, kidx, eff_lo, eff_hi, desc[3])
        if not ok or #pt_arr ~= 8 then
            return 0
        end
        local val = _wb_unpack_f(_wb_str_f64_be, _wb_buf_str(pt_arr, 8))
        cache_k[kidx] = val
        raw_k[kidx] = nil
        return val
    end
    if kind == 3 then
        local pt_rec, ok = _wb_dec_const_env(desc[2], pid, kidx, eff_lo, eff_hi, desc[3])
        if not ok or #pt_rec < 2 then
            return _wb_buf_str({{}}, 0)
        end
        local scnt = pt_rec[1] * 256 + pt_rec[2]
        if #pt_rec ~= 2 + scnt * 4 then
            return _wb_buf_str({{}}, 0)
        end
        local parts = {{}}
        local pv = _wb_band(eff_lo, 0)
        local rbuf = _wb_bcreate(scnt * 2)
        local rmask = _wb_band(eff_lo + kidx * 227, 65535)
        for si = 0, scnt - 1 do
            local base = 3 + si * 4
            local m_idx = pt_rec[base] * 256 + pt_rec[base + 1]
            local m_val = pt_rec[base + 2] * 256 + pt_rec[base + 3]
            local fi = _wb_bxor(m_idx, m_val)
            parts[si + 1] = vmb_get_frag(fi, pv)
            local m_fi = _wb_bxor(fi, _wb_band(rmask + si * 239, 65535))
            local roff = si * 2
            _wb_bwu8(rbuf, roff, _wb_band(_wb_rshift(m_fi, 8), 255))
            _wb_bwu8(rbuf, roff + 1, _wb_band(m_fi, 255))
        end
        for zi = 1, #pt_rec do
            pt_rec[zi] = 0
        end
        local full_s = _wb_str_join(parts, scnt)
        local sb_arr = {{}}
        for bi = 1, #full_s do
            sb_arr[bi] = _wb_byte(full_s, bi)
        end
        local crc_s = _wb_crc32_arr(sb_arr, 1, #sb_arr)
        if crc_s ~= desc[4] then
            return _wb_buf_str({{}}, 0)
        end
        cache_k[kidx] = {{ sentinel, rbuf, scnt }}
        raw_k[kidx] = nil
        return full_s
    end
    if kind == 4 then
        local pt_z, ok = _wb_dec_const_env(desc[2], pid, kidx, eff_lo, eff_hi, desc[3])
        if not ok or #pt_z ~= 4 then
            return 0
        end
        local zz = pt_z[1] * 16777216 + pt_z[2] * 65536 + pt_z[3] * 256 + pt_z[4]
        local val = _wb_zz_dec(zz)
        cache_k[kidx] = val
        raw_k[kidx] = nil
        return val
    end
    if kind == 5 then
        local pt_sp, ok = _wb_dec_const_env(desc[2], pid, kidx, eff_lo, eff_hi, desc[3])
        if not ok or #pt_sp ~= 10 then
            return 0
        end
        local q_zz = pt_sp[1] * 16777216 + pt_sp[2] * 65536 + pt_sp[3] * 256 + pt_sp[4]
        local r_zz = pt_sp[5] * 16777216 + pt_sp[6] * 65536 + pt_sp[7] * 256 + pt_sp[8]
        local sc = pt_sp[9] * 256 + pt_sp[10]
        local val = _wb_zz_dec(q_zz) * sc + _wb_zz_dec(r_zz)
        cache_k[kidx] = val
        raw_k[kidx] = nil
        return val
    end
    return nil
end

local function vmb_next_u8(st)
    local bp = st[11]
    if bp >= st[19] then
        st[16] = true
        return 0
    end
    local ct = _wb_bru8(st[9], bp)
    st[11] = bp + 1
    local sk = st[12]
    local elo = st[13]
    local add_m = _wb_band(_wb_bxor(_wb_rshift(sk, 3), _wb_rshift(elo, 9)), 255)
    local xor_m = _wb_band(_wb_bxor(sk, elo, _wb_rshift(sk, 11)), 255)
    local pt = _wb_band(_wb_bxor(ct, xor_m) + 256 - add_m, 255)
    st[12] = _wb_band(_wb_rotl32(sk, {profile.autokey_rot}) + {profile.autokey_add} + pt, 4294967295)
    return pt
end

{stream_varint_luau}

local function vmb_jump_edge(st, eid)
    local jbuf = st[10]
    local eff_lo, eff_hi = st[13], st[14]
    local sh1 = _wb_band(eid, 15) + 1
    local sh2 = _wb_band(eid, 15) + 3
    local jm0 = _wb_bxor(eff_lo, _wb_rotl32(eff_hi, sh1))
    local jm1 = _wb_bxor(eff_hi, _wb_rotl32(eff_lo, sh2))
    local off = eid * 8
    local cur_sk = st[12]
    st[11] = _wb_bxor(_wb_bru32(jbuf, off), cur_sk, jm0)
    st[12] = _wb_bxor(cur_sk, _wb_bxor(_wb_bru32(jbuf, off + 4), jm1))
end

{htbl_defs}
_wb_freeze_tbl(VMB_HTBL)
_wb_freeze_tbl(VMB_HTAG)

local function vmb_has_proto(cap_id)
    return VMB_PROTOS[cap_id] ~= nil or VMB_SLICES[cap_id] ~= nil
end

local function vmb_get_proto(req_cap)
    local hit = VMB_PROTOS[req_cap]
    if hit ~= nil then
        return hit
    end
    local sl_rec = VMB_SLICES[req_cap]
    if sl_rec == nil then
        return nil
    end
    local sbuf_sl, n_sl, sl_seed = sl_rec[1], sl_rec[2], sl_rec[3]
    local bytes = {{}}
    for bi = 1, n_sl do
        local mb = _wb_bru8(sbuf_sl, bi - 1)
        bytes[bi] = _wb_bxor(mb, _wb_band(sl_seed + req_cap * 17 + bi * 67, 255))
        _wb_bwu8(sbuf_sl, bi - 1, 0)
    end
    VMB_SLICES[req_cap] = nil
    local pos = 1
    local function read_u8()
        local v = bytes[pos] or 0
        pos += 1
        return v
    end
    local function read_u32_be()
        local b0, b1, b2, b3 = bytes[pos] or 0, bytes[pos + 1] or 0, bytes[pos + 2] or 0, bytes[pos + 3] or 0
        pos += 4
        return b0 * 16777216 + b1 * 65536 + b2 * 256 + b3
    end
{varint_reader_luau}

    local h1 = read_varint()
    local h2 = read_varint()
    local h3 = read_varint()
    local h4 = read_varint()
    local h5 = read_varint()
    if h1 < 0 or h2 < 0 or h3 < 0 or h4 < 0 or h5 < 0 then
        return nil
    end

    local cap_id, num_params, va_tier, num_locals, max_stack
    if {layout.header_order_b} == 0 then
        cap_id, num_params, va_tier, num_locals, max_stack = h1, h2, h3, h4, h5
    elseif {layout.header_order_b} == 1 then
        num_locals, max_stack, cap_id, num_params, va_tier = h1, h2, h3, h4, h5
    elseif {layout.header_order_b} == 2 then
        num_params, num_locals, cap_id, max_stack, va_tier = h1, h2, h3, h4, h5
    else
        max_stack, va_tier, num_params, num_locals, cap_id = h1, h2, h3, h4, h5
    end
    if cap_id ~= req_cap or pos + 7 > n_sl then
        return nil
    end

    local proto_salt = read_u32_be()
    local masked_entry_skey = read_u32_be()
    local va_bits = _wb_bxor(va_tier, _wb_band(proto_salt, 3))
    local is_vararg = (_wb_band(va_bits, 1) == 1)
    local is_guardian = (_wb_band(_wb_rshift(va_bits, 1), 1) == 1)

    local pk_lo, pk_hi = _wb_derive_pk({profile.proto_secret_root}, cap_id, proto_salt, vmb_mat_guard)
    local entry_skey = _wb_bxor(masked_entry_skey, pk_hi)

    local raw_consts = {{}}
    local const_cache = {{}}
    local nil_sentinel = {{}}
    local upvals = {{}}
    local captured = {{}}
    local sbuf = nil
    local jbuf = nil
    local sbuf_len = 0

    local function read_sec_consts()
        local num_consts = read_varint()
        if num_consts < 0 then return false end
        for k = 0, num_consts - 1 do
            local tag = read_u8()
            if tag == {t_nil} then
                const_cache[k] = nil_sentinel
            elseif tag == {t_bf} then
                raw_consts[k] = {{ 1, false }}
            elseif tag == {t_bt} then
                raw_consts[k] = {{ 1, true }}
            elseif tag == {t_f64} then
                local mac_f = read_u32_be()
                local enc = {{}}
                for j = 1, 8 do
                    enc[j] = read_u8()
                end
                raw_consts[k] = {{ 2, enc, mac_f }}
            elseif tag == {t_utf8_recipe} then
                local rlen = read_varint()
                if rlen < 0 then return false end
                local mac_r = read_u32_be()
                local crc_s = read_u32_be()
                local enc = {{}}
                for j = 1, rlen do
                    enc[j] = read_u8()
                end
                raw_consts[k] = {{ 3, enc, mac_r, crc_s }}
            elseif tag == {t_i32_zz} then
                local mac_z = read_u32_be()
                local enc = {{}}
                for j = 1, 4 do
                    enc[j] = read_u8()
                end
                raw_consts[k] = {{ 4, enc, mac_z }}
            elseif tag == {t_split_num} then
                local mac_sp = read_u32_be()
                local enc = {{}}
                for j = 1, 10 do
                    enc[j] = read_u8()
                end
                raw_consts[k] = {{ 5, enc, mac_sp }}
            end
        end
        return true
    end

    local function read_sec_upvals()
        local num_upvals = read_varint()
        if num_upvals < 0 then return false end
        for u = 1, num_upvals do
            local enc_u = read_varint()
            if enc_u < 0 then return false end
            upvals[u] = enc_u
        end
        return true
    end

    local function read_sec_cap()
        local num_cap = read_varint()
        if num_cap < 0 then return false end
        for c = 1, num_cap do
            local cs = read_varint()
            if cs < 0 then return false end
            captured[c] = cs
        end
        return true
    end

    local function read_sec_stream()
        local num_insts = read_varint()
        local num_edges = read_varint()
        local slen = read_varint()
        if num_insts <= 0 or num_edges < 0 or slen <= 0 then
            return false
        end
        if pos + num_edges * 8 + slen - 1 > n_sl then
            return false
        end
        sbuf_len = slen
        jbuf = _wb_bcreate(num_edges * 8)
        for ei = 0, num_edges - 1 do
            _wb_bwu32(jbuf, ei * 8, read_u32_be())
            _wb_bwu32(jbuf, ei * 8 + 4, read_u32_be())
        end
        sbuf = _wb_bcreate(slen)
        for si = 0, slen - 1 do
            _wb_bwu8(sbuf, si, read_u8())
        end
        return true
    end

{sec_readers_luau}

    local p_end = pos - 1
    local stored_tag = read_u32_be()
    local calc_tag = _wb_bxor(_wb_fnv32_arr(bytes, 1, p_end, vmb_stream_iv), pk_lo)
    for zi = 1, n_sl do
        bytes[zi] = 0
    end
    if calc_tag ~= stored_tag then
        return nil
    end

    local proto_rec = {{
        [{pb[0]}] = cap_id,
        [{pb[1]}] = num_params,
        [{pb[2]}] = is_vararg,
        [{pb[3]}] = num_locals,
        [{pb[4]}] = max_stack,
        [{pb[5]}] = const_cache,
        [{pb[6]}] = upvals,
        [{pb[7]}] = captured,
        [{pb[8]}] = sbuf,
        [{pb[9]}] = raw_consts,
        [{pb[10]}] = nil_sentinel,
        [{pb[11]}] = pk_lo,
        [{pb[12]}] = pk_hi,
        [{pb[13]}] = jbuf,
        [{pb[14]}] = sbuf_len,
        [{pb[15]}] = entry_skey,
        [{pb[16]}] = is_guardian,
    }}
    VMB_PROTOS[cap_id] = proto_rec
    return proto_rec
end

local function vmb_decode_blob(raw_b85)
    if #raw_b85 ~= {len(first_carrier)} then return end
    VMB_CARRIERS[1] = raw_b85
    local joined_b85 = _wb_reassemble_shards(VMB_CARRIERS, VMB_RECIPE, {r_iv_b}, {r_mult_b}, {r_add_b}, _wb_poison_b)
    WB1B_B85 = ""
    if #joined_b85 == 0 then return end
    local enc_bytes = _wb_b85_dec(joined_b85, {cspec.b85_whiten_init_b}, {cspec.b85_whiten_mult_b})
    local feistel_out = _wb_rolling_unmask(enc_bytes, {layout.b85_mult_b}, {layout.b85_add_b}, {layout.b85_fall_b}, {layout.feistel_k1_b}, {layout.feistel_k2_b})
    if #feistel_out == 0 then return end
    local duplex_out, tdiff = _wb_duplex_dec(feistel_out, {layout.duplex_nonce_b}, {layout.duplex_domain_b}, {aead_tag}, _wb_poison_b)
    local aead_p = _wb_band(tdiff, 255)
    if tdiff ~= 0 and aead_p == 0 then
        aead_p = 163
    end
    local xiv, xmult, xadd = _wb_live_iv_b, {layout.outer_xor_mult_b}, {layout.outer_xor_add_b}
    local xstate = _wb_band(_wb_bxor(xiv, _wb_poison_b, aead_p), 255)
    local n_fo = #duplex_out
    local bytes = {{}}
    local xi = 1
    repeat
        if xi > n_fo then
            break
        end
        bytes[xi] = _wb_bxor(duplex_out[xi], xstate)
        duplex_out[xi] = 0
        xstate = _wb_band(xstate * xmult + xadd, 255)
        xi += 1
        if _wb_band(xstate, 0) ~= 0 then
            continue
        end
    until xi > n_fo
    local expected_hash = {blob_hash}
    local h_diff = 0
    if _wb_band(expected_hash, 4294967295) ~= 0 then
        local h = {bh_init}
        for hi = 1, n_fo do
            local b = bytes[hi]
            local lo = _wb_band(_wb_lshift(h, {bh_rot}), 4294967295)
            local hb = _wb_band(_wb_rshift(h, {bh_rrot}), 4294967295)
            h = _wb_band(_wb_bxor(_wb_bor(lo, hb), b), 4294967295)
        end
        h_diff = _wb_band(_wb_bxor(h, expected_hash), 255)
        if h ~= expected_hash and h_diff == 0 then
            h_diff = 149
        end
    end
    local meta_diff = 0
    if {has_meta} == 1 then
        meta_diff = _wb_verify_meta(bytes, {exp_epoch}, {exp_feat}, {exp_topo}, {exp_ufold})
    end
    local vmb_p = _wb_bxor(_wb_poison_b, aead_p, h_diff, meta_diff)
    if vmb_p ~= 0 then
        local ps = vmb_p
        for pi_b = 1, n_fo do
            ps = _wb_band(ps * 89 + pi_b * 59, 255)
            bytes[pi_b] = _wb_bxor(bytes[pi_b], ps)
        end
    end
    local pos = 1
    if {has_meta} == 1 then
        pos = 25
    else
        pos = 37
    end
    local function read_u8()
        local v = bytes[pos]
        pos += 1
        return v
    end
    local function read_u16_be()
        local b0, b1 = bytes[pos], bytes[pos + 1]
        pos += 2
        return b0 * 256 + b1
    end
    local function read_u32_be()
        local b0, b1, b2, b3 = bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]
        pos += 4
        return b0 * 16777216 + b1 * 65536 + b2 * 256 + b3
    end
{varint_reader_luau}

    if pos + 14 > n_fo then
        return
    end
    local m0, m1, m2, m3 = read_u8(), read_u8(), read_u8(), read_u8()
    if _wb_magic_tag(m0, m1, m2, m3, {cspec.magic_tag_seed_b}) ~= {exp_magic_b_tag} then
        return
    end
    local ver = read_u8()
    local pflags = read_u8()
    local stream_iv = read_u32_be()
    local exp_dec_dig = read_u32_be()
    local n_dispatch = read_u8()
    if pos + n_dispatch * 3 - 1 > n_fo then
        return
    end
    local disp_pairs = {{}}
    for di = 1, n_dispatch do
        local code = read_u8()
        local tok = read_u8()
        local lenc = read_u8()
        disp_pairs[di] = {{ code, tok * 256 + lenc }}
        local mc = _wb_bxor(code, vmb_p)
        VMB_DISPATCH[mc] = tok
        VMB_DLANE[mc] = lenc
    end
    local actual_dec_dig = _wb_dec_guard_digest(disp_pairs, n_dispatch, {profile.decoder_guard_seed})
    local d_guard_diff = _wb_band(_wb_bxor(actual_dec_dig, exp_dec_dig), 255)
    if actual_dec_dig ~= exp_dec_dig and d_guard_diff == 0 then
        d_guard_diff = 191
    end
    if d_guard_diff ~= 0 then
        for di = 1, n_dispatch do
            local p = disp_pairs[di]
            VMB_DISPATCH[p[1]] = _wb_bxor(_wb_rshift(p[2], 8), d_guard_diff)
        end
    end
    _wb_freeze_tbl(VMB_DISPATCH)
    _wb_freeze_tbl(VMB_DLANE)
    vmb_mat_guard = _wb_bor(vmb_p, d_guard_diff)
    vmb_stream_iv = stream_iv
    if ver ~= 8 then
        return
    end
    if _wb_band(pflags, 3) ~= {layout.header_order_b} or _wb_band(_wb_rshift(pflags, 2), 1) ~= {is_r6} then
        return
    end

    local frag_count = read_varint()
    if frag_count < 0 then return end
    for fi = 0, frag_count - 1 do
        local flen = read_varint()
        if flen < 0 or pos + 6 + flen - 1 > n_fo then return end
        local fsalt = read_u16_be()
        local fmac = read_u32_be()
        local fct = {{}}
        for j = 1, flen do
            fct[j] = read_u8()
        end
        VMB_FRAG_CT[fi] = {{ fct, fsalt, fmac }}
    end

    local proto_count = read_varint()
    if proto_count < 0 then return end

    local sl_seed = _wb_bxor({sl_seed_const}, _wb_band(vmb_mat_guard * 257, 65535))
    local p_idx = 1
    repeat
        if p_idx > proto_count or pos + 5 > n_fo then
            break
        end
        local masked_cap = read_u16_be()
        local masked_len = read_u32_be()
        local cap_id = _wb_band(_wb_bxor(masked_cap, {cap_mask_b}), 65535)
        local rec_len = _wb_bxor(masked_len, {profile.proto_secret_root}, _wb_band(cap_id * 15217, 4294967295))
        if rec_len <= 4 or pos + rec_len - 1 > n_fo then
            break
        end
        local sbuf_sl = _wb_bcreate(rec_len)
        for si = 1, rec_len do
            local rb = bytes[pos]
            pos += 1
            _wb_bwu8(sbuf_sl, si - 1, _wb_bxor(rb, _wb_band(sl_seed + cap_id * 17 + si * 67, 255)))
        end
        VMB_SLICES[cap_id] = {{ sbuf_sl, rec_len, sl_seed }}
        p_idx += 1
        if _wb_band(sl_seed, 0) ~= 0 then
            continue
        end
    until p_idx > proto_count
    for zi = 1, n_fo do
        bytes[zi] = 0
    end
end

local function vmb_execute(proto, upvals, env, Bridge, ...)
    local eff_lo, eff_hi = _wb_eff_pk(proto[{pb[11]}], proto[{pb[12]}], proto[{pb[16]}])
    local l_bias = 11 + _wb_band(eff_lo, 31)
    local sp_base = 19 + _wb_band(eff_hi, 31)
    local f_can_b = _wb_bxor(_wb_rotl32(eff_hi, 7), eff_lo)
    local S = {{ [1] = eff_lo, [2] = eff_hi, [3] = f_can_b }}
    local L = {{ [1] = eff_hi }}
    local cells = {{}}
    local packed_in = _wb_pack(...)
    local n_in = packed_in.n
    local n_params = proto[{pb[1]}]
    local n_locs = proto[{pb[3]}]
    for i = 1, n_params do
        L[l_bias + i - 1] = packed_in[i]
    end
    local varargs = {{ [{layout.tuple_len_key}] = 0 }}
    if proto[{pb[2]}] and n_in > n_params then
        local vc = n_in - n_params
        varargs[{layout.tuple_len_key}] = vc
        for i = 1, vc do
            varargs[i] = packed_in[n_params + i]
        end
    end

    local slen = proto[{pb[14]}]
    local init_can = _wb_bxor(eff_lo, eff_hi)
    local st = {{
        S,
        sp_base,
        L,
        cells,
        upvals,
        env,
        Bridge,
        proto,
        proto[{pb[8]}],
        proto[{pb[13]}],
        0,
        proto[{pb[15]}],
        eff_lo,
        eff_hi,
        varargs,
        false,
        nil,
        0,
        slen,
        l_bias,
        sp_base,
        init_can,
        0,
    }}
    local _ad_gate = _wb_band(eff_hi, 3)

    repeat
        if st[16] or st[11] >= slen then
            break
        end
        if _wb_band(_wb_mul32(_wb_bor(st[12], 1), _wb_bor(st[12], 1)), 7) ~= 1 then
            _ad_gate = _wb_bxor(_ad_gate, 15)
            continue
        end
        repeat
            local op = vmb_next_u8(st)
            local tok = VMB_DISPATCH[op]
            local fn = VMB_HTBL[tok]
            if not fn then
                st[16] = true
                continue
            end
            local l_raw = _wb_bxor(VMB_DLANE[op] or 0, _wb_band(op * {cspec.lane_mult_b} + {cspec.lane_salt_b}, 255))
            st[23] = _wb_band(l_raw, 3)
            local l_chk = _wb_rshift(l_raw, 2)
            local exp_lchk = _wb_band(op * 43 + tok * 17, 63)
            local exp_can = _wb_band(_wb_rotl32(st[22], 3) + (VMB_HTAG[tok] or 0), 4294967295)
            fn(st)
            st[12] = _wb_bxor(st[12], _wb_bxor(st[22], exp_can), _wb_bxor(l_chk, exp_lchk))
        until true
        if _ad_gate > 7 then
            continue
        end
    until st[16] or st[11] >= slen

    local c_ok_b = (S[3] == f_can_b)
    for _zi = 0, n_locs - 1 do
        L[l_bias + _zi] = nil
    end
    if not c_ok_b then
        return
    end
    if st[17] ~= nil then
        return _wb_unpack(st[17], 1, st[18])
    end
end
"""

    @classmethod
    def _loki_predicate_b(cls, drbg: WraithDRBG, expect_true: bool = True) -> str:
        mode = drbg.rand_range(0, 4)
        if mode == 0:
            op_s = "==" if expect_true else "~="
            return f"st[1][3] {op_s} _wb_bxor(_wb_rotl32(st[14], 7), st[13])"
        if mode == 1:
            op_s = "==" if expect_true else "~="
            return f"_wb_bxor(st[1][1], st[13]) {op_s} _wb_poison_b"
        if mode == 2:
            op_s = "==" if expect_true else "~="
            return f"_wb_bxor(st[3][1], st[14]) {op_s} _wb_boot_taint"
        rhs = "0" if expect_true else "1"
        return f"_wb_band(_wb_mul32(_wb_band(st[1][2] + st[3][1], 65535), _wb_band(st[1][2] + st[3][1], 65535) + 1), 1) == {rhs}"

    @classmethod
    def _decoy_stmt_b(cls, drbg: WraithDRBG) -> str:
        kind = drbg.rand_range(0, 5)
        if kind == 0:
            return "st[1][st[2]] = _wb_bxor(st[13], st[14])"
        if kind == 1:
            return "st[12] = _wb_bxor(st[12], st[2])"
        if kind == 2:
            return "st[3][st[20]] = st[1][st[21]]"
        if kind == 3:
            return "st[2] = st[21]"
        return "st[1][st[2]] = (st[11] == st[19])"

    @classmethod
    def _wrap_loki_b(cls, real_stmt: str, drbg: WraithDRBG, ind: str) -> str:
        decoy = cls._decoy_stmt_b(drbg)
        if drbg.rand_range(0, 2) == 0:
            pred = cls._loki_predicate_b(drbg, expect_true=True)
            return f"{ind}if {pred} then\n{ind}    {real_stmt}\n{ind}else\n{ind}    {decoy}\n{ind}end"
        pred = cls._loki_predicate_b(drbg, expect_true=False)
        return f"{ind}if {pred} then\n{ind}    {decoy}\n{ind}else\n{ind}    {real_stmt}\n{ind}end"

    @classmethod
    def _build_closure_table(
        cls,
        profile: VMBDiversificationProfile,
        layout: OpaqueRuntimeLayout,
        drbg: WraithDRBG,
    ) -> str:
        closure_entries, _ = derive_vmb_dispatch_topology(
            profile.handler_shuffle,
            profile.proto_secret_root,
            profile.decoder_guard_seed,
            profile.dispatch_xor_mask,
        )
        pm = drbg.rand_range(29, 121) * 2 + 1
        pa = drbg.rand_range(17, 239)
        tm = drbg.rand_range(101, 997) * 2 + 1
        ta = drbg.rand_range(53, 4093)

        items: list[str] = []
        for idx1, (tok, ops_tup, htag) in enumerate(closure_entries, start=1):
            if ops_tup is None:
                body = cls._decoy_closure_body(drbg, htag ^ 0x5A5A, "        ")
            elif len(ops_tup) == 1:
                body = cls._handler_closure_body(ops_tup[0], layout, drbg, htag, "        ")
            else:
                body = cls._merged_closure_body(ops_tup, layout, drbg, htag, "        ")
            mtok = (tok ^ ((idx1 * pm + pa) & 0xFF)) & 0xFF
            mtag = (htag ^ ((idx1 * tm + ta) & 0xFFFF)) & 0xFFFF
            items.append(f"    {{ {mtok}, {mtag}, function(st)\n{body}\n    end }}")

        packed_arr = ",\n".join(items)
        return (
            "do\n"
            f"    local _hp = {{\n{packed_arr}\n    }}\n"
            "    for _hi = 1, #_hp do\n"
            "        local _it = _hp[_hi]\n"
            f"        local _tk = _wb_bxor(_it[1], _wb_band(_hi * {pm} + {pa}, 255))\n"
            f"        local _tg = _wb_bxor(_it[2], _wb_band(_hi * {tm} + {ta}, 65535))\n"
            "        VMB_HTAG[_tk] = _tg\n"
            "        VMB_HTBL[_tk] = _it[3]\n"
            "        _hp[_hi] = nil\n"
            "    end\n"
            "end"
        )

    @classmethod
    def _merged_closure_body(
        cls,
        ops_tup: tuple[VMBOp, ...],
        layout: OpaqueRuntimeLayout,
        drbg: WraithDRBG,
        htag: int,
        i: str,
    ) -> str:
        can = f"{i}st[22] = _wb_band(_wb_rotl32(st[22], 3) + {htag}, 4294967295)\n"
        b0 = cls._handler_core_body(ops_tup[0], layout, drbg, i + "        ")
        b1 = cls._handler_core_body(ops_tup[1], layout, drbg, i + "        ")
        b2 = cls._handler_core_body(ops_tup[2], layout, drbg, i + "        ")
        b3 = cls._handler_core_body(ops_tup[3], layout, drbg, i + "        ")
        return (
            can
            + f"{i}local dl = st[23]\n"
            + f"{i}if dl < 2 then\n"
            + f"{i}    if dl == 0 then\n"
            + f"{b0}\n"
            + f"{i}    else\n"
            + f"{b1}\n"
            + f"{i}    end\n"
            + f"{i}else\n"
            + f"{i}    if dl == 2 then\n"
            + f"{b2}\n"
            + f"{i}    else\n"
            + f"{b3}\n"
            + f"{i}    end\n"
            + f"{i}end"
        )

    @classmethod
    def _decoy_closure_body(cls, drbg: WraithDRBG, htag: int, i: str) -> str:
        k = drbg.rand_range(0, 5)
        can_line = f"{i}st[22] = _wb_band(_wb_rotl32(st[22], 3) + {htag}, 4294967295)"
        if k == 0:
            op = "local u = vmb_next_varint(st); local sp = st[2] + 1; st[2] = sp; st[1][sp] = _wb_bxor(u, st[13])"
        elif k == 1:
            op = "local S, sp = st[1], st[2]; local b = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; S[sp] = (S[sp] == b)"
        elif k == 2:
            op = "local u = vmb_next_varint(st); st[3][st[20] + u] = st[1][st[2]]"
        elif k == 3:
            op = "vmb_jump_edge(st, vmb_next_varint(st))"
        else:
            op = "local S, sp = st[1], st[2]; S[sp] = not S[sp]"
        return can_line + "\n" + cls._wrap_loki_b(op, drbg, i)

    @classmethod
    def _handler_closure_body(
        cls,
        mnem: VMBOp,
        layout: OpaqueRuntimeLayout,
        drbg: WraithDRBG,
        htag: int,
        i: str,
    ) -> str:
        can = f"{i}st[22] = _wb_band(_wb_rotl32(st[22], 3) + {htag}, 4294967295)\n"
        return can + cls._handler_core_body(mnem, layout, drbg, i)

    @classmethod
    def _handler_core_body(
        cls,
        mnem: VMBOp,
        layout: OpaqueRuntimeLayout,
        drbg: WraithDRBG,
        i: str,
    ) -> str:
        t_tag = layout.tuple_tag_key
        t_len = layout.tuple_len_key

        if mnem == VMBOp.B_PUSHK:
            return cls._wrap_loki_b(
                "local u1 = vmb_next_varint(st); local sp = st[2] + 1; st[2] = sp; st[1][sp] = vmb_resolve_const(st[8], u1, st[13], st[14])",
                drbg,
                i,
            )
        if mnem == VMBOp.B_PUSHNIL:
            return cls._wrap_loki_b("local sp = st[2] + 1; st[2] = sp; st[1][sp] = nil", drbg, i)
        if mnem == VMBOp.B_PUSHTRUE:
            return cls._wrap_loki_b("local sp = st[2] + 1; st[2] = sp; st[1][sp] = true", drbg, i)
        if mnem == VMBOp.B_PUSHFALSE:
            return cls._wrap_loki_b("local sp = st[2] + 1; st[2] = sp; st[1][sp] = false", drbg, i)
        if mnem == VMBOp.B_POP:
            return f"{i}local S, sp = st[1], st[2]; S[sp] = nil; st[2] = sp - 1"
        if mnem == VMBOp.B_DUP:
            return cls._wrap_loki_b("local S, sp = st[1], st[2] + 1; st[2] = sp; S[sp] = S[sp - 1]", drbg, i)
        if mnem == VMBOp.B_SWAP:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; S[sp - 1], S[sp] = S[sp], S[sp - 1]", drbg, i)
        if mnem == VMBOp.B_LOADL:
            return cls._wrap_loki_b(
                "local u1 = vmb_next_varint(st); local sp = st[2] + 1; st[2] = sp; st[1][sp] = st[3][st[20] + u1]",
                drbg,
                i,
            )
        if mnem == VMBOp.B_STOREL:
            return cls._wrap_loki_b(
                "local u1 = vmb_next_varint(st); local S, sp = st[1], st[2]; st[3][st[20] + u1] = S[sp]; S[sp] = nil; st[2] = sp - 1",
                drbg,
                i,
            )
        if mnem == VMBOp.B_BOXCELL:
            return cls._wrap_loki_b(
                "local idx = st[20] + vmb_next_varint(st); st[4][idx] = _wb_cell_new(st[3][idx])",
                drbg,
                i,
            )
        if mnem == VMBOp.B_LOADCELL:
            return (
                f"{i}local idx = st[20] + vmb_next_varint(st)\n"
                f"{i}local c = st[4][idx]\n"
                f"{i}local sp = st[2] + 1; st[2] = sp\n"
                f"{i}st[1][sp] = if c ~= nil then _wb_cell_get(c) else st[3][idx]"
            )
        if mnem == VMBOp.B_STORECELL:
            return (
                f"{i}local idx = st[20] + vmb_next_varint(st)\n"
                f"{i}local S, sp = st[1], st[2]; local val = S[sp]; S[sp] = nil; st[2] = sp - 1\n"
                f"{i}local c = st[4][idx]\n"
                f"{i}if c ~= nil then _wb_cell_set(c, val) else st[4][idx] = _wb_cell_new(val) end"
            )
        if mnem == VMBOp.B_CLOSESCOPE:
            return cls._wrap_loki_b("st[4][st[20] + vmb_next_varint(st)] = nil", drbg, i)
        if mnem == VMBOp.B_ENVGUARD:
            return (
                f"{i}local u1 = vmb_next_varint(st)\n"
                f"{i}local u2 = vmb_next_varint(st)\n"
                f"{i}st[12] = _wb_bxor(st[12], _wb_rotl32(_wb_band(_wb_bxor(_wb_live_guard(u2), u1), 65535), 9))"
            )
        if mnem == VMBOp.B_LOADUP:
            return cls._wrap_loki_b(
                "local u1 = vmb_next_varint(st); local sp = st[2] + 1; st[2] = sp; st[1][sp] = _wb_cell_get(st[5][u1 + 1])",
                drbg,
                i,
            )
        if mnem == VMBOp.B_STOREUP:
            return cls._wrap_loki_b(
                "local u1 = vmb_next_varint(st); local S, sp = st[1], st[2]; _wb_cell_set(st[5][u1 + 1], S[sp]); S[sp] = nil; st[2] = sp - 1",
                drbg,
                i,
            )
        if mnem == VMBOp.B_LOADENV:
            return cls._wrap_loki_b(
                "local u1 = vmb_next_varint(st); local sp = st[2] + 1; st[2] = sp; st[1][sp] = st[6][vmb_resolve_const(st[8], u1, st[13], st[14])]",
                drbg,
                i,
            )
        if mnem == VMBOp.B_STOREENV:
            return cls._wrap_loki_b(
                "local u1 = vmb_next_varint(st); local S, sp = st[1], st[2]; st[6][vmb_resolve_const(st[8], u1, st[13], st[14])] = S[sp]; S[sp] = nil; st[2] = sp - 1",
                drbg,
                i,
            )
        if mnem == VMBOp.B_NEWTBL:
            return cls._wrap_loki_b(
                "local _u1 = vmb_next_varint(st); local _u2 = vmb_next_varint(st); local sp = st[2] + 1; st[2] = sp; st[1][sp] = {}",
                drbg,
                i,
            )
        if mnem == VMBOp.B_GETTBL:
            return cls._wrap_loki_b(
                "local S, sp = st[1], st[2]; local k = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; S[sp] = S[sp][k]",
                drbg,
                i,
            )
        if mnem == VMBOp.B_SETTBL:
            return cls._wrap_loki_b(
                "local S, sp = st[1], st[2]; local v, k, t = S[sp], S[sp - 1], S[sp - 2]; S[sp], S[sp - 1], S[sp - 2] = nil, nil, nil; st[2] = sp - 3; t[k] = v",
                drbg,
                i,
            )
        if mnem == VMBOp.B_APPARR:
            return (
                f"{i}local u1 = vmb_next_varint(st); local u2 = vmb_next_varint(st)\n"
                f"{i}local S, sp = st[1], st[2]\n"
                f"{i}local val, tbl = S[sp], S[sp - 1]\n"
                f"{i}S[sp], S[sp - 1] = nil, nil; st[2] = sp - 2\n"
                f"{i}if u2 == 1 and _wb_type(val) == _wb_str_tbl and val[{t_tag}] then\n"
                f"{i}    for ti = 1, val[{t_len}] do tbl[u1 + ti - 1] = val[ti] end\n"
                f"{i}else\n"
                f"{i}    tbl[u1] = val\n"
                f"{i}end"
            )
        if mnem == VMBOp.B_ADD:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; local b = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; local a = S[sp]; S[sp] = a + b", drbg, i)
        if mnem == VMBOp.B_SUB:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; local b = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; local a = S[sp]; S[sp] = a - b", drbg, i)
        if mnem == VMBOp.B_MUL:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; local b = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; local a = S[sp]; S[sp] = a * b", drbg, i)
        if mnem == VMBOp.B_DIV:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; local b = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; S[sp] = S[sp] / b", drbg, i)
        if mnem == VMBOp.B_IDIV:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; local b = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; S[sp] = S[sp] // b", drbg, i)
        if mnem == VMBOp.B_MOD:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; local b = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; S[sp] = S[sp] % b", drbg, i)
        if mnem == VMBOp.B_POW:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; local b = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; S[sp] = S[sp] ^ b", drbg, i)
        if mnem == VMBOp.B_CONCAT:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; local b = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; S[sp] = S[sp] .. b", drbg, i)
        if mnem == VMBOp.B_EQ:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; local b = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; S[sp] = (S[sp] == b)", drbg, i)
        if mnem == VMBOp.B_NE:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; local b = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; S[sp] = (S[sp] ~= b)", drbg, i)
        if mnem == VMBOp.B_LT:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; local b = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; S[sp] = (S[sp] < b)", drbg, i)
        if mnem == VMBOp.B_LE:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; local b = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; S[sp] = (S[sp] <= b)", drbg, i)
        if mnem == VMBOp.B_GT:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; local b = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; S[sp] = (S[sp] > b)", drbg, i)
        if mnem == VMBOp.B_GE:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; local b = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; S[sp] = (S[sp] >= b)", drbg, i)
        if mnem == VMBOp.B_NEG:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; S[sp] = -S[sp]", drbg, i)
        if mnem == VMBOp.B_NOT:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; S[sp] = not S[sp]", drbg, i)
        if mnem == VMBOp.B_LEN:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; S[sp] = #S[sp]", drbg, i)
        if mnem == VMBOp.B_JMP:
            return f"{i}vmb_jump_edge(st, vmb_next_varint(st))"
        if mnem == VMBOp.B_JMPT:
            return (
                f"{i}local eid = vmb_next_varint(st)\n"
                f"{i}local S, sp = st[1], st[2]; local c = S[sp]; S[sp] = nil; st[2] = sp - 1\n"
                f"{i}if c then vmb_jump_edge(st, eid) end"
            )
        if mnem == VMBOp.B_JMPF:
            return (
                f"{i}local eid = vmb_next_varint(st)\n"
                f"{i}local S, sp = st[1], st[2]; local c = S[sp]; S[sp] = nil; st[2] = sp - 1\n"
                f"{i}if not c then vmb_jump_edge(st, eid) end"
            )
        if mnem == VMBOp.B_CLOSURE:
            return cls._wrap_loki_b(
                "local u1 = vmb_next_varint(st); local sp = st[2] + 1; st[2] = sp; st[1][sp] = st[7][3](u1, st[3], st[4], st[5], st[20])",
                drbg,
                i,
            )
        if mnem == VMBOp.B_CALL:
            return (
                f"{i}local u1 = vmb_next_varint(st); local res_enc = vmb_next_varint(st)\n"
                f"{i}local nargs = _wb_rshift(u1, 1)\n"
                f"{i}local last_mr = (_wb_band(u1, 1) == 1)\n"
                f"{i}local S, sp = st[1], st[2]\n"
                f"{i}local base = sp - nargs\n"
                f"{i}local fn = S[base]\n"
                f"{i}local args, total_args = st[7][2](S, base, nargs, last_mr)\n"
                f"{i}S[base] = nil\n"
                f"{i}sp = base - 1\n"
                f"{i}local res = _wb_pack(fn(_wb_unpack(args, 1, total_args)))\n"
                f"{i}if res_enc == 65535 then\n"
                f"{i}    res[{t_tag}] = true\n"
                f"{i}    res[{t_len}] = res.n\n"
                f"{i}    sp += 1; S[sp] = res\n"
                f"{i}elseif res_enc > 0 then\n"
                f"{i}    for ri = 1, res_enc do sp += 1; S[sp] = res[ri] end\n"
                f"{i}end\n"
                f"{i}st[2] = sp"
            )
        if mnem == VMBOp.B_VARARG:
            return (
                f"{i}local res_enc = vmb_next_varint(st)\n"
                f"{i}local S, sp, varargs = st[1], st[2], st[15]\n"
                f"{i}if res_enc == 65535 then\n"
                f"{i}    local vn = varargs[{t_len}]\n"
                f"{i}    local t = {{ [{t_tag}] = true, [{t_len}] = vn }}\n"
                f"{i}    for vi = 1, vn do t[vi] = varargs[vi] end\n"
                f"{i}    sp += 1; S[sp] = t\n"
                f"{i}else\n"
                f"{i}    for vi = 1, res_enc do sp += 1; S[sp] = varargs[vi] end\n"
                f"{i}end\n"
                f"{i}st[2] = sp"
            )
        if mnem == VMBOp.B_PREPITER:
            return (
                f"{i}local S, sp = st[1], st[2]\n"
                f"{i}local f, s, c = st[7][4](S[sp - 2], S[sp - 1], S[sp])\n"
                f"{i}S[sp - 2], S[sp - 1], S[sp] = f, s, c"
            )
        if mnem == VMBOp.B_RET:
            return (
                f"{i}local nret_raw = vmb_next_varint(st); local u2 = vmb_next_varint(st)\n"
                f"{i}local S, sp = st[1], st[2]\n"
                f"{i}local base = sp - nret_raw\n"
                f"{i}local rvals, total_ret = st[7][2](S, base, nret_raw, u2 == 1)\n"
                f"{i}st[2] = st[21]\n"
                f"{i}st[16] = true; st[17] = rvals; st[18] = total_ret"
            )
        if mnem == VMBOp.B_LOAD2:
            return cls._wrap_loki_b(
                "local u1 = vmb_next_varint(st); local u2 = vmb_next_varint(st); local lb = st[20]; local S, L, sp = st[1], st[3], st[2] + 2; st[2] = sp; S[sp - 1] = L[lb + u1]; S[sp] = L[lb + u2]",
                drbg,
                i,
            )
        if mnem == VMBOp.B_LOADK_STOREL:
            return cls._wrap_loki_b(
                "local u1 = vmb_next_varint(st); local u2 = vmb_next_varint(st); st[3][st[20] + u2] = vmb_resolve_const(st[8], u1, st[13], st[14])",
                drbg,
                i,
            )
        if mnem == VMBOp.B_ADD_STOREL:
            return cls._wrap_loki_b(
                "local u1 = vmb_next_varint(st); local S, sp = st[1], st[2]; local b, a = S[sp], S[sp - 1]; S[sp], S[sp - 1] = nil, nil; st[2] = sp - 2; st[3][st[20] + u1] = a + b",
                drbg,
                i,
            )
        if mnem == VMBOp.B_SUB_STOREL:
            return cls._wrap_loki_b(
                "local u1 = vmb_next_varint(st); local S, sp = st[1], st[2]; local b, a = S[sp], S[sp - 1]; S[sp], S[sp - 1] = nil, nil; st[2] = sp - 2; st[3][st[20] + u1] = a - b",
                drbg,
                i,
            )
        if mnem == VMBOp.B_MUL_STOREL:
            return cls._wrap_loki_b(
                "local u1 = vmb_next_varint(st); local S, sp = st[1], st[2]; local b, a = S[sp], S[sp - 1]; S[sp], S[sp - 1] = nil, nil; st[2] = sp - 2; st[3][st[20] + u1] = a * b",
                drbg,
                i,
            )
        if mnem == VMBOp.B_ADD_NUM:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; local b = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; S[sp] = (S[sp] - (-b)) * 1", drbg, i)
        if mnem == VMBOp.B_SUB_NUM:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; local b = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; S[sp] = (S[sp] + (-b)) * 1", drbg, i)
        if mnem == VMBOp.B_MUL_NUM:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; local b = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; S[sp] = (S[sp] * b) * 1", drbg, i)
        if mnem == VMBOp.B_LT_NUM:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; local b = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; S[sp] = ((S[sp] - b) < 0)", drbg, i)
        if mnem == VMBOp.B_LE_NUM:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; local b = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; S[sp] = ((S[sp] - b) <= 0)", drbg, i)
        if mnem == VMBOp.B_EQ_PRIM:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; local b = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; S[sp] = _wb_raweq(S[sp], b)", drbg, i)
        if mnem == VMBOp.B_CONCAT_STR:
            return cls._wrap_loki_b("local S, sp = st[1], st[2]; local b = S[sp]; S[sp] = nil; sp -= 1; st[2] = sp; S[sp] = S[sp] .. b", drbg, i)
        if mnem == VMBOp.B_INC_LOCAL_K:
            return cls._wrap_loki_b(
                "local u1 = vmb_next_varint(st); local u2 = vmb_next_varint(st); local idx = st[20] + u1; st[3][idx] = st[3][idx] + vmb_resolve_const(st[8], u2, st[13], st[14])",
                drbg,
                i,
            )
        if mnem == VMBOp.B_LOAD2_ADD:
            return cls._wrap_loki_b(
                "local u1 = vmb_next_varint(st); local u2 = vmb_next_varint(st); local lb, L, sp = st[20], st[3], st[2] + 1; st[2] = sp; st[1][sp] = L[lb + u1] + L[lb + u2]",
                drbg,
                i,
            )
        if mnem == VMBOp.B_LOAD2_SUB:
            return cls._wrap_loki_b(
                "local u1 = vmb_next_varint(st); local u2 = vmb_next_varint(st); local lb, L, sp = st[20], st[3], st[2] + 1; st[2] = sp; st[1][sp] = L[lb + u1] - L[lb + u2]",
                drbg,
                i,
            )
        if mnem == VMBOp.B_EQ_JMPT:
            return (
                f"{i}local eid = vmb_next_varint(st)\n"
                f"{i}local S, sp = st[1], st[2]\n"
                f"{i}local b, a = S[sp], S[sp - 1]\n"
                f"{i}S[sp], S[sp - 1] = nil, nil; st[2] = sp - 2\n"
                f"{i}if a == b then vmb_jump_edge(st, eid) end"
            )
        if mnem == VMBOp.B_LT_JMPT:
            return (
                f"{i}local eid = vmb_next_varint(st)\n"
                f"{i}local S, sp = st[1], st[2]\n"
                f"{i}local b, a = S[sp], S[sp - 1]\n"
                f"{i}S[sp], S[sp - 1] = nil, nil; st[2] = sp - 2\n"
                f"{i}if a < b then vmb_jump_edge(st, eid) end"
            )
        if mnem == VMBOp.B_NE_JMPT:
            return (
                f"{i}local eid = vmb_next_varint(st)\n"
                f"{i}local S, sp = st[1], st[2]\n"
                f"{i}local b, a = S[sp], S[sp - 1]\n"
                f"{i}S[sp], S[sp - 1] = nil, nil; st[2] = sp - 2\n"
                f"{i}if a ~= b then vmb_jump_edge(st, eid) end"
            )
        if mnem == VMBOp.B_LE_JMPT:
            return (
                f"{i}local eid = vmb_next_varint(st)\n"
                f"{i}local S, sp = st[1], st[2]\n"
                f"{i}local b, a = S[sp], S[sp - 1]\n"
                f"{i}S[sp], S[sp - 1] = nil, nil; st[2] = sp - 2\n"
                f"{i}if a <= b then vmb_jump_edge(st, eid) end"
            )
        if mnem == VMBOp.B_DIV_STOREL:
            return cls._wrap_loki_b(
                "local u1 = vmb_next_varint(st); local S, sp = st[1], st[2]; local b, a = S[sp], S[sp - 1]; S[sp], S[sp - 1] = nil, nil; st[2] = sp - 2; st[3][st[20] + u1] = a / b",
                drbg,
                i,
            )
        if mnem == VMBOp.B_LOAD2_MUL:
            return cls._wrap_loki_b(
                "local u1 = vmb_next_varint(st); local u2 = vmb_next_varint(st); local lb, L, sp = st[20], st[3], st[2] + 1; st[2] = sp; st[1][sp] = L[lb + u1] * L[lb + u2]",
                drbg,
                i,
            )
        raise ValueError(f"Unhandled VMBOp {mnem}")
