import json
import struct

from wraithbyte.diversification import VMADiversificationProfile, WraithDRBG
from wraithbyte.security.crypto import (
    BuildMetadataBlock,
    WraithCipherSpec,
    compute_magic_header_tag,
    shard_encoded_payload,
)
from wraithbyte.serialization import OpaqueRuntimeLayout, encode_encrypted_base85_blob
from wraithbyte.virtualization.vm_a.bytecode import (
    LAYOUT_PERMUTATIONS,
    SECTION_PERMUTATIONS_A,
    VMAOp,
    _normalize_const_tags_a,
    derive_vma_dispatch_topology,
)


class VMARuntimeGenerator:
    @classmethod
    def generate_luau_runtime(
        cls,
        profile: VMADiversificationProfile,
        wb1a_blob: bytes,
        layout: OpaqueRuntimeLayout,
        blob_hash: int = 0,
        meta_block: BuildMetadataBlock | None = None,
    ) -> str:
        cspec = layout.cipher_spec or WraithCipherSpec.from_seed(b"WB1A_DEFAULT_SPEC")
        b85_payload, aead_tag = encode_encrypted_base85_blob(
            raw_blob=wb1a_blob,
            initial_key=layout.b85_init_a,
            mult_key=layout.b85_mult_a,
            add_key=layout.b85_add_a,
            fallback_key=layout.b85_fall_a,
            feistel_k1=layout.feistel_k1_a,
            feistel_k2=layout.feistel_k2_a,
            cipher_spec=cspec,
            nonce=layout.duplex_nonce_a,
            domain_tag=layout.duplex_domain_a,
            whiten_init=cspec.b85_whiten_init_a,
            whiten_mult=cspec.b85_whiten_mult_a,
        )

        shard_seed = struct.pack(
            "<II",
            profile.proto_secret_root & 0xFFFFFFFF,
            profile.decoder_guard_seed & 0xFFFFFFFF,
        )
        carriers, recipe, r_iv_a, r_mult_a, r_add_a = shard_encoded_payload(
            encoded=b85_payload,
            spec=cspec,
            seed=shard_seed,
            domain="WB1A_SHARDS_V7",
        )
        first_carrier = carriers[0] if carriers else ""
        other_carriers = ", ".join(json.dumps(c).replace("--", "-\\x2D") for c in carriers[1:])
        first_slot_a = "(_wb_poison == 0 and WB1A_B85 or _wb_str_num)"
        carriers_luau = f"{{ {first_slot_a}, {other_carriers} }}" if other_carriers else f"{{ {first_slot_a} }}"
        recipe_luau = "{" + ",".join(str(v) for v in recipe) + "}"

        p0, p1, p2 = LAYOUT_PERMUTATIONS[profile.layout_permutation_id]
        inv_perm = [0, 0, 0]
        inv_perm[p0] = 0
        inv_perm[p1] = 1
        inv_perm[p2] = 2
        f_names = ("f0", "f1", "f2")
        ia_src, ib_src, ic_src = f_names[inv_perm[0]], f_names[inv_perm[1]], f_names[inv_perm[2]]

        pa = layout.proto_a_keys
        t_nil, t_false, t_true, t_f64, _t_str_raw, t_str_recipe, t_i32_zz, t_split_num = _normalize_const_tags_a(
            profile.const_tags
        )
        ws = profile.word_slice_id & 3
        rot_lo = ((ws * 3) + 5) & 31
        rot_hi = ((ws * 5) + 9) & 0x1F
        sec_perm = SECTION_PERMUTATIONS_A[profile.section_order_id % 6]

        exp_epoch = meta_block.epoch_token if meta_block else 0
        exp_feat = meta_block.feature_mask if meta_block else 0
        exp_topo = meta_block.topology_digest if meta_block else 0
        exp_ufold = meta_block.uuid_fold if meta_block else 0
        has_meta = 1 if meta_block is not None else 0
        exp_magic_a_tag = compute_magic_header_tag(cspec.magic_a, cspec.magic_tag_seed_a)
        bh_init = cspec.blob_hash_init
        bh_rot = cspec.blob_hash_rot
        bh_rrot = 32 - bh_rot

        if ws == 0:
            ws_unpack_luau = """
            local op_w = _wb_band(w_lo, 255)
            local f0 = _wb_band(_wb_rshift(w_lo, 8), 65535)
            local f1 = _wb_bor(_wb_rshift(w_lo, 24), _wb_lshift(_wb_band(w_hi, 255), 8))
            local f2 = _wb_band(_wb_rshift(w_hi, 8), 65535)
            local chk = _wb_band(_wb_rshift(w_hi, 24), 255)"""
        elif ws == 1:
            ws_unpack_luau = """
            local chk = _wb_band(w_lo, 255)
            local op_w = _wb_band(_wb_rshift(w_lo, 8), 255)
            local f0 = _wb_band(_wb_rshift(w_lo, 16), 65535)
            local f1 = _wb_band(w_hi, 65535)
            local f2 = _wb_band(_wb_rshift(w_hi, 16), 65535)"""
        elif ws == 2:
            ws_unpack_luau = """
            local f0 = _wb_band(w_lo, 65535)
            local f1 = _wb_band(_wb_rshift(w_lo, 16), 65535)
            local f2 = _wb_band(w_hi, 65535)
            local op_w = _wb_band(_wb_rshift(w_hi, 16), 255)
            local chk = _wb_band(_wb_rshift(w_hi, 24), 255)"""
        else:
            ws_unpack_luau = """
            local f2 = _wb_band(w_lo, 65535)
            local op_w = _wb_band(_wb_rshift(w_lo, 16), 255)
            local f0 = _wb_bor(_wb_rshift(w_lo, 24), _wb_lshift(_wb_band(w_hi, 255), 8))
            local f1 = _wb_band(_wb_rshift(w_hi, 8), 65535)
            local chk = _wb_band(_wb_rshift(w_hi, 24), 255)"""

        sec_readers: list[str] = []
        for s_id in sec_perm:
            if s_id == 0:
                sec_readers.append("    read_sec_consts()")
            elif s_id == 1:
                sec_readers.append("    read_sec_cds()")
            elif s_id == 2:
                sec_readers.append("    if not read_sec_insts() then return nil end")
        sec_readers_luau = "\n".join(sec_readers)

        bst_items, _ = derive_vma_dispatch_topology(
            profile.handler_shuffle,
            profile.proto_secret_root,
            profile.decoder_guard_seed,
        )
        htag_entries = ", ".join(f"[{h_idx}] = {h_tag}" for h_idx, _ops, h_tag in bst_items)
        hdrbg = WraithDRBG(shard_seed, "VMA_LOKI_HANDLERS_V4")
        dispatch_tree = cls._emit_bst_node(bst_items, layout, hdrbg, indent="            ")
        cap_mask_a = (profile.proto_secret_root >> 8) & 0xFFFF
        sl_seed_const = (profile.pool_secret_lo ^ 0x5A3C) & 0xFFFF

        return f"""
local WB1A_B85 = [=======[{first_carrier}]=======]
local VMA_CARRIERS = {carriers_luau}
local VMA_RECIPE = {recipe_luau}
local VMA_PROTOS = {{}}
local VMA_SLICES = {{}}
local VMA_DISPATCH = {{}}
local VMA_DLANE = {{}}
local VMA_HTAG = {{ {htag_entries} }}
local VMA_FRAG_CT = {{}}
local VMA_FRAG_CACHE = {{}}
local vma_mat_guard = 0

local function vma_get_frag(fi, poison_v)
    if _wb_poison ~= 0 then
        return _wb_buf_str({{}}, 0)
    end
    local hit = VMA_FRAG_CACHE[fi]
    if hit ~= nil then
        local fbuf, flen, fseed = hit[1], hit[2], hit[3]
        local out_b = {{}}
        for ci = 1, flen do
            local mb = _wb_bru8(fbuf, ci - 1)
            out_b[ci] = _wb_bxor(mb, _wb_band(fseed + ci * 73 + poison_v, 255))
        end
        return _wb_buf_str(out_b, flen)
    end
    local entry = VMA_FRAG_CT[fi]
    if not entry then
        return _wb_buf_str({{}}, 0)
    end
    local pt_arr, ok = _wb_dec_const_env(entry[1], entry[2], fi, _wb_bxor({profile.pool_secret_lo}, poison_v), {profile.pool_secret_hi}, entry[3])
    if not ok then
        local scr = {{}}
        local n_pt = #pt_arr
        for si = 1, n_pt do
            scr[si] = _wb_band(pt_arr[si] + 97 + si * 13, 255)
            pt_arr[si] = 0
        end
        return _wb_buf_str(scr, n_pt)
    end
    local flen = #pt_arr
    local fseed = _wb_band(fi * 97 + 163, 255)
    local fbuf = _wb_bcreate(flen)
    local out_b = {{}}
    for ci = 1, flen do
        local pb = pt_arr[ci]
        out_b[ci] = pb
        _wb_bwu8(fbuf, ci - 1, _wb_bxor(pb, _wb_band(fseed + ci * 73, 255)))
        pt_arr[ci] = 0
    end
    VMA_FRAG_CT[fi] = nil
    VMA_FRAG_CACHE[fi] = {{ fbuf, flen, fseed }}
    return _wb_buf_str(out_b, flen)
end

local function vma_resolve_const(proto, kidx, eff_lo, eff_hi)
    local raw_k = proto[{pa[9]}]
    local cache_k = proto[{pa[6]}]
    local sentinel = proto[{pa[10]}]
    local cached = cache_k[kidx]
    if cached ~= nil then
        if cached == sentinel then
            return nil
        end
        if _wb_type(cached) == _wb_str_tbl and cached[1] == sentinel then
            local rbuf, scnt = cached[2], cached[3]
            local parts = {{}}
            local pv = _wb_band(eff_lo, 0)
            local rmask = _wb_band(eff_lo + kidx * 193, 65535)
            for si = 0, scnt - 1 do
                local roff = si * 2
                local m_fi = _wb_bru8(rbuf, roff) + _wb_bru8(rbuf, roff + 1) * 256
                local fi = _wb_bxor(m_fi, _wb_band(rmask + si * 251, 65535))
                parts[si + 1] = vma_get_frag(fi, pv)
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
    local pid = proto[{pa[0]}]
    if kind == 2 then
        local pt_arr, ok = _wb_dec_const_env(desc[2], pid, kidx, eff_lo, eff_hi, desc[3])
        if not ok or #pt_arr ~= 8 then
            return 0
        end
        local val = _wb_unpack_f(_wb_str_f64_le, _wb_buf_str(pt_arr, 8))
        cache_k[kidx] = val
        raw_k[kidx] = nil
        return val
    end
    if kind == 3 then
        local pt_rec, ok = _wb_dec_const_env(desc[2], pid, kidx, eff_lo, eff_hi, desc[3])
        if not ok or #pt_rec < 2 then
            return _wb_buf_str({{}}, 0)
        end
        local scnt = pt_rec[1] + pt_rec[2] * 256
        if #pt_rec ~= 2 + scnt * 4 then
            return _wb_buf_str({{}}, 0)
        end
        local parts = {{}}
        local pv = _wb_band(eff_lo, 0)
        local rbuf = _wb_bcreate(scnt * 2)
        local rmask = _wb_band(eff_lo + kidx * 193, 65535)
        for si = 0, scnt - 1 do
            local base = 3 + si * 4
            local m_idx = pt_rec[base] + pt_rec[base + 1] * 256
            local m_val = pt_rec[base + 2] + pt_rec[base + 3] * 256
            local fi = _wb_bxor(m_idx, m_val)
            parts[si + 1] = vma_get_frag(fi, pv)
            local m_fi = _wb_bxor(fi, _wb_band(rmask + si * 251, 65535))
            local roff = si * 2
            _wb_bwu8(rbuf, roff, _wb_band(m_fi, 255))
            _wb_bwu8(rbuf, roff + 1, _wb_band(_wb_rshift(m_fi, 8), 255))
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
        local zz = pt_z[1] + pt_z[2] * 256 + pt_z[3] * 65536 + pt_z[4] * 16777216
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
        local q_zz = pt_sp[1] + pt_sp[2] * 256 + pt_sp[3] * 65536 + pt_sp[4] * 16777216
        local r_zz = pt_sp[5] + pt_sp[6] * 256 + pt_sp[7] * 65536 + pt_sp[8] * 16777216
        local sc = pt_sp[9] + pt_sp[10] * 256
        local val = _wb_zz_dec(q_zz) * sc + _wb_zz_dec(r_zz)
        cache_k[kidx] = val
        raw_k[kidx] = nil
        return val
    end
    return nil
end

local function vma_has_proto(cap_id)
    return VMA_PROTOS[cap_id] ~= nil or VMA_SLICES[cap_id] ~= nil
end

local function vma_get_proto(req_cap)
    local hit = VMA_PROTOS[req_cap]
    if hit ~= nil then
        return hit
    end
    local sl_rec = VMA_SLICES[req_cap]
    if sl_rec == nil then
        return nil
    end
    local sbuf, n_sl, sl_seed = sl_rec[1], sl_rec[2], sl_rec[3]
    local bytes = {{}}
    for bi = 1, n_sl do
        local mb = _wb_bru8(sbuf, bi - 1)
        bytes[bi] = _wb_bxor(mb, _wb_band(sl_seed + req_cap * 13 + bi * 59, 255))
        _wb_bwu8(sbuf, bi - 1, 0)
    end
    VMA_SLICES[req_cap] = nil
    local pos = 1
    local function read_u8()
        local v = bytes[pos] or 0
        pos += 1
        return v
    end
    local function read_u16()
        local b0, b1 = bytes[pos] or 0, bytes[pos + 1] or 0
        pos += 2
        return b0 + b1 * 256
    end
    local function read_u32()
        local b0, b1, b2, b3 = bytes[pos] or 0, bytes[pos + 1] or 0, bytes[pos + 2] or 0, bytes[pos + 3] or 0
        pos += 4
        return b0 + b1 * 256 + b2 * 65536 + b3 * 16777216
    end
    if n_sl < 24 then
        return nil
    end
    local cap_id, num_params, va_tier, max_regs
    if {layout.header_order_a} == 0 then
        cap_id = read_u16()
        num_params = read_u8()
        va_tier = read_u8()
        max_regs = read_u16()
    elseif {layout.header_order_a} == 1 then
        max_regs = read_u16()
        cap_id = read_u16()
        va_tier = read_u8()
        num_params = read_u8()
    elseif {layout.header_order_a} == 2 then
        num_params = read_u8()
        max_regs = read_u16()
        cap_id = read_u16()
        va_tier = read_u8()
    else
        va_tier = read_u8()
        num_params = read_u8()
        max_regs = read_u16()
        cap_id = read_u16()
    end
    if cap_id ~= req_cap then
        return nil
    end
    local num_upvals = read_u16()
    local num_captured = read_u16()
    local num_consts = read_u16()
    local proto_salt = read_u32()
    local masked_entry_ek = read_u32()

    local va_bits = _wb_bxor(va_tier, _wb_band(proto_salt, 3))
    local is_vararg = (_wb_band(va_bits, 1) == 1)
    local is_guardian = (_wb_band(_wb_rshift(va_bits, 1), 1) == 1)

    local pk_lo, pk_hi = _wb_derive_pk({profile.proto_secret_root}, cap_id, proto_salt, vma_mat_guard)
    local entry_ek = _wb_bxor(masked_entry_ek, pk_hi)

    local upvals = {{}}
    for u = 1, num_upvals do
        upvals[u] = read_u32()
    end

    local captured = {{}}
    for c = 1, num_captured do
        captured[c] = read_u16()
    end

    local raw_consts = {{}}
    local const_cache = {{}}
    local nil_sentinel = {{}}
    local call_descs = {{}}
    local ibuf = nil
    local jbuf = nil
    local n_inst_words = 0

    local function read_sec_consts()
        for k = 0, num_consts - 1 do
            local tag = read_u8()
            if tag == {t_nil} then
                const_cache[k] = nil_sentinel
            elseif tag == {t_false} then
                raw_consts[k] = {{ 1, false }}
            elseif tag == {t_true} then
                raw_consts[k] = {{ 1, true }}
            elseif tag == {t_f64} then
                local mac_f = read_u32()
                local enc = {{}}
                for j = 1, 8 do
                    enc[j] = read_u8()
                end
                raw_consts[k] = {{ 2, enc, mac_f }}
            elseif tag == {t_str_recipe} then
                local rlen = read_u16()
                local mac_r = read_u32()
                local crc_s = read_u32()
                local enc = {{}}
                for j = 1, rlen do
                    enc[j] = read_u8()
                end
                raw_consts[k] = {{ 3, enc, mac_r, crc_s }}
            elseif tag == {t_i32_zz} then
                local mac_z = read_u32()
                local enc = {{}}
                for j = 1, 4 do
                    enc[j] = read_u8()
                end
                raw_consts[k] = {{ 4, enc, mac_z }}
            elseif tag == {t_split_num} then
                local mac_sp = read_u32()
                local enc = {{}}
                for j = 1, 10 do
                    enc[j] = read_u8()
                end
                raw_consts[k] = {{ 5, enc, mac_sp }}
            end
        end
    end

    local function read_sec_cds()
        local eff_cd_lo, eff_cd_hi = _wb_eff_pk(pk_lo, pk_hi, is_guardian)
        local num_cd = read_u16()
        for ci = 0, num_cd - 1 do
            local e_flags = read_u8()
            local e_res = read_u16()
            local e_nargs = read_u16()
            local cd_m = _wb_bor(_wb_band(_wb_bxor(_wb_band(_wb_rshift(eff_cd_lo, 3), 65535), _wb_band(eff_cd_hi, 65535), _wb_band((ci + 1) * 40503, 65535)), 65535), 1)
            local nargs = _wb_bxor(e_nargs, _wb_band(cd_m * 3 + 17, 65535))
            if pos + nargs * 2 - 1 > n_sl then
                nargs = 0
            end
            local aregs = {{}}
            for ai = 1, nargs do
                aregs[ai] = read_u16()
            end
            call_descs[ci] = {{
                [{layout.cd_flag_key}] = e_flags,
                [{layout.cd_res_key}] = e_res,
                [{layout.cd_args_key}] = aregs,
                [{layout.cd_nargs_key}] = e_nargs,
            }}
        end
    end

    local function read_sec_insts()
        local num_insts = read_u32()
        local num_edges = read_u16()
        if num_insts == 0 or pos + num_edges * 8 + num_insts * 8 - 1 > n_sl then
            return false
        end
        n_inst_words = num_insts
        jbuf = _wb_bcreate(num_edges * 8)
        for ei = 0, num_edges - 1 do
            local joff = ei * 8
            _wb_bwu32(jbuf, joff, read_u32())
            _wb_bwu32(jbuf, joff + 4, read_u32())
        end
        ibuf = _wb_bcreate(num_insts * 8)
        for idx = 0, num_insts - 1 do
            local off = idx * 8
            _wb_bwu32(ibuf, off, read_u32())
            _wb_bwu32(ibuf, off + 4, read_u32())
        end
        return true
    end

{sec_readers_luau}

    local p_end = pos - 1
    local stored_crc = read_u32()
    local calc_crc = _wb_bxor(_wb_crc32_arr(bytes, 1, p_end), pk_lo)
    for zi = 1, n_sl do
        bytes[zi] = 0
    end
    if calc_crc ~= stored_crc then
        return nil
    end

    local proto_rec = {{
        [{pa[0]}] = cap_id,
        [{pa[1]}] = num_params,
        [{pa[2]}] = is_vararg,
        [{pa[3]}] = max_regs,
        [{pa[4]}] = upvals,
        [{pa[5]}] = captured,
        [{pa[6]}] = const_cache,
        [{pa[7]}] = call_descs,
        [{pa[8]}] = ibuf,
        [{pa[9]}] = raw_consts,
        [{pa[10]}] = nil_sentinel,
        [{pa[11]}] = pk_lo,
        [{pa[12]}] = pk_hi,
        [{pa[13]}] = jbuf,
        [{pa[14]}] = n_inst_words,
        [{pa[15]}] = entry_ek,
        [{pa[16]}] = is_guardian,
    }}
    VMA_PROTOS[cap_id] = proto_rec
    return proto_rec
end

local function vma_decode_blob(raw_b85)
    if #raw_b85 ~= {len(first_carrier)} then return end
    VMA_CARRIERS[1] = raw_b85
    local joined_b85 = _wb_reassemble_shards(VMA_CARRIERS, VMA_RECIPE, {r_iv_a}, {r_mult_a}, {r_add_a}, _wb_poison_a)
    WB1A_B85 = ""
    if #joined_b85 == 0 then return end
    local enc_bytes = _wb_b85_dec(joined_b85, {cspec.b85_whiten_init_a}, {cspec.b85_whiten_mult_a})
    local feistel_out = _wb_rolling_unmask(enc_bytes, {layout.b85_mult_a}, {layout.b85_add_a}, {layout.b85_fall_a}, {layout.feistel_k1_a}, {layout.feistel_k2_a})
    if #feistel_out == 0 then return end
    local duplex_out, tdiff = _wb_duplex_dec(feistel_out, {layout.duplex_nonce_a}, {layout.duplex_domain_a}, {aead_tag}, _wb_poison_a)
    local aead_p = _wb_band(tdiff, 255)
    if tdiff ~= 0 and aead_p == 0 then
        aead_p = 157
    end
    local xiv, xmult, xadd = _wb_live_iv_a, {layout.outer_xor_mult_a}, {layout.outer_xor_add_a}
    local xstate = _wb_band(_wb_bxor(xiv, _wb_poison_a, aead_p), 255)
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
            h_diff = 137
        end
    end
    local meta_diff = 0
    if {has_meta} == 1 then
        meta_diff = _wb_verify_meta(bytes, {exp_epoch}, {exp_feat}, {exp_topo}, {exp_ufold})
    end
    local vma_p = _wb_bxor(_wb_poison_a, aead_p, h_diff, meta_diff)
    if vma_p ~= 0 then
        local ps = vma_p
        for pi_b = 1, n_fo do
            ps = _wb_band(ps * 73 + pi_b * 41, 255)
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
    local function read_u16()
        local b0, b1 = bytes[pos], bytes[pos + 1]
        pos += 2
        return b0 + b1 * 256
    end
    local function read_u32()
        local b0, b1, b2, b3 = bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]
        pos += 4
        return b0 + b1 * 256 + b2 * 65536 + b3 * 16777216
    end

    if pos + 15 > n_fo then
        return
    end
    local m0, m1, m2, m3 = read_u8(), read_u8(), read_u8(), read_u8()
    if _wb_magic_tag(m0, m1, m2, m3, {cspec.magic_tag_seed_a}) ~= {exp_magic_a_tag} then
        return
    end
    local ver = read_u8()
    local pflags = read_u8()
    local layout_id = read_u8()
    local _salt = read_u32()
    local exp_dec_dig = read_u32()
    local n_dispatch = read_u8()
    if pos + n_dispatch * 3 - 1 > n_fo then
        return
    end
    local disp_pairs = {{}}
    for di = 1, n_dispatch do
        local code = read_u8()
        local hidx = read_u8()
        local lenc = read_u8()
        disp_pairs[di] = {{ code, hidx * 256 + lenc }}
        local mc = _wb_bxor(code, vma_p)
        VMA_DISPATCH[mc] = hidx
        VMA_DLANE[mc] = lenc
    end
    local actual_dec_dig = _wb_dec_guard_digest(disp_pairs, n_dispatch, {profile.decoder_guard_seed})
    local d_guard_diff = _wb_band(_wb_bxor(actual_dec_dig, exp_dec_dig), 255)
    if actual_dec_dig ~= exp_dec_dig and d_guard_diff == 0 then
        d_guard_diff = 179
    end
    if d_guard_diff ~= 0 then
        for di = 1, n_dispatch do
            local p = disp_pairs[di]
            VMA_DISPATCH[p[1]] = _wb_bxor(_wb_rshift(p[2], 8), d_guard_diff)
        end
    end
    _wb_freeze_tbl(VMA_DISPATCH)
    _wb_freeze_tbl(VMA_DLANE)
    _wb_freeze_tbl(VMA_HTAG)
    vma_mat_guard = _wb_bor(vma_p, d_guard_diff)
    if ver ~= 7 or layout_id ~= {profile.layout_permutation_id} then
        return
    end
    if _wb_band(pflags, 3) ~= {layout.header_order_a} or _wb_band(_wb_rshift(pflags, 2), 3) ~= {ws} then
        return
    end

    local frag_count = read_u16()
    for fi = 0, frag_count - 1 do
        local flen = read_u16()
        local fsalt = read_u16()
        local fmac = read_u32()
        local fct = {{}}
        for j = 1, flen do
            fct[j] = read_u8()
        end
        VMA_FRAG_CT[fi] = {{ fct, fsalt, fmac }}
    end

    local proto_count = read_u16()
    local sl_seed = _wb_bxor({sl_seed_const}, _wb_band(vma_mat_guard * 257, 65535))
    local p_idx = 1
    repeat
        if p_idx > proto_count or pos + 5 > n_fo then
            break
        end
        local masked_cap = read_u16()
        local masked_len = read_u32()
        local cap_id = _wb_band(_wb_bxor(masked_cap, {cap_mask_a}), 65535)
        local rec_len = _wb_bxor(masked_len, {profile.proto_secret_root}, _wb_band(cap_id * 17881, 4294967295))
        if rec_len <= 4 or pos + rec_len - 1 > n_fo then
            break
        end
        local sbuf = _wb_bcreate(rec_len)
        for si = 1, rec_len do
            local rb = bytes[pos]
            pos += 1
            _wb_bwu8(sbuf, si - 1, _wb_bxor(rb, _wb_band(sl_seed + cap_id * 13 + si * 59, 255)))
        end
        VMA_SLICES[cap_id] = {{ sbuf, rec_len, sl_seed }}
        p_idx += 1
        if _wb_band(sl_seed, 0) ~= 0 then
            continue
        end
    until p_idx > proto_count
    for zi = 1, n_fo do
        bytes[zi] = 0
    end
end

local function vma_execute(proto, upvals, env, Bridge, ...)
    local eff_lo, eff_hi = _wb_eff_pk(proto[{pa[11]}], proto[{pa[12]}], proto[{pa[16]}])
    local r_bias = 17 + _wb_band(eff_hi, 63)
    local f_can = _wb_bxor(_wb_rotl32(eff_lo, 9), eff_hi)
    local R = {{ [1] = eff_lo, [2] = eff_hi, [3] = f_can }}
    local cells = {{}}
    local packed_in = _wb_pack(...)
    local n_in = packed_in.n
    local n_params = proto[{pa[1]}]
    local max_r = proto[{pa[3]}]
    for i = 1, n_params do
        R[r_bias + i - 1] = packed_in[i]
    end
    local varargs = {{ [{layout.tuple_len_key}] = 0 }}
    if proto[{pa[2]}] and n_in > n_params then
        local vc = n_in - n_params
        varargs[{layout.tuple_len_key}] = vc
        for i = 1, vc do
            varargs[i] = packed_in[n_params + i]
        end
    end

    local ibuf = proto[{pa[8]}]
    local jbuf = proto[{pa[13]}]
    local n_inst = proto[{pa[14]}]
    local call_descs = proto[{pa[7]}]
    local pc = 0
    local ek = proto[{pa[15]}]
    local _ad_gate = _wb_band(eff_lo, 3)

    repeat
        if pc >= n_inst then
            break
        end
        if _wb_band(_wb_mul32(_wb_bor(ek, 1), _wb_bor(ek, 1)), 7) ~= 1 then
            _ad_gate = _wb_bxor(_ad_gate, 15)
            continue
        end
        local _ret_flag = false
        local _ret_vals = nil
        local _ret_cnt = 0
        repeat
            local off = pc * 8
            local enc_lo = _wb_bru32(ibuf, off)
            local enc_hi = _wb_bru32(ibuf, off + 4)
            local im1 = _wb_band((pc + 1) * {profile.inst_imix_lo & 0xFFFF}, 4294967295)
            local im2 = _wb_band((pc + 3) * {profile.inst_imix_hi & 0xFFFF}, 4294967295)
            local m_lo = _wb_bxor(ek, eff_lo, im1)
            local m_hi = _wb_bxor(_wb_rotl32(ek, {profile.pad_rot_hi}), eff_hi, im2)
            local w_lo = _wb_rotr32(_wb_bxor(enc_lo, m_lo), {rot_lo})
            local w_hi = _wb_rotr32(_wb_bxor(enc_hi, m_hi), {rot_hi})
{ws_unpack_luau}
            local op_unx = _wb_bxor(op_w, _wb_band(_wb_rshift(m_hi, 9), 255))
            local op = _wb_band(op_unx + 256 - _wb_band(_wb_rshift(m_lo, 17), 255), 255)
            local exp_chk = _wb_band(op * 31 + f0 + f1 * 7 + f2 * 13 + {ws * 19}, 255)
            if chk ~= exp_chk then
                pc = n_inst
                continue
            end
            local ia, ib, ic = {ia_src}, {ib_src}, {ic_src}
            local ra, rb, rc = r_bias + ia, r_bias + ib, r_bias + ic
            pc += 1
            ek = _wb_band(_wb_rotl32(ek, {profile.cfg_ratchet_rot}) + {profile.cfg_ratchet_add}, 4294967295)
            local h_idx = VMA_DISPATCH[op]
            if not h_idx then
                pc = n_inst
                continue
            end
            local l_raw = _wb_bxor(VMA_DLANE[op] or 0, _wb_band(op * {cspec.lane_mult_a} + {cspec.lane_salt_a}, 255))
            local d_lane = _wb_band(l_raw, 3)
            local l_chk = _wb_rshift(l_raw, 2)
            local exp_lchk = _wb_band(op * 37 + h_idx * 13, 63)
            local h_can = 0
{dispatch_tree}
            ek = _wb_bxor(ek, _wb_bxor(h_can, VMA_HTAG[h_idx] or 65535), _wb_bxor(l_chk, exp_lchk))
        until true
        if _ret_flag then
            local c_ok = (R[3] == f_can)
            for _zi = 0, max_r - 1 do
                R[r_bias + _zi] = nil
            end
            if not c_ok then
                return
            end
            return _wb_unpack(_ret_vals, 1, _ret_cnt)
        end
        if _ad_gate > 7 then
            continue
        end
    until pc >= n_inst
end
"""

    @classmethod
    def _loki_predicate(cls, drbg: WraithDRBG, expect_true: bool = True) -> str:
        mode = drbg.rand_range(0, 4)
        if mode == 0:
            op_s = "==" if expect_true else "~="
            return f"R[3] {op_s} f_can"
        if mode == 1:
            op_s = "==" if expect_true else "~="
            return f"_wb_bxor(R[1], eff_lo) {op_s} _wb_poison_a"
        if mode == 2:
            op_s = "==" if expect_true else "~="
            return f"_wb_bxor(R[2], eff_hi) {op_s} _wb_boot_taint"
        rhs = "0" if expect_true else "1"
        return f"_wb_band(_wb_mul32(_wb_band(R[1] + R[2], 65535), _wb_band(R[1] + R[2], 65535) + 1), 1) == {rhs}"

    @classmethod
    def _decoy_stmt_a(cls, drbg: WraithDRBG) -> str:
        kind = drbg.rand_range(0, 5)
        if kind == 0:
            return "R[ra] = _wb_bxor(ib, ic)"
        if kind == 1:
            return "R[ra] = R[rc]"
        if kind == 2:
            return "ek = _wb_bxor(ek, ra)"
        if kind == 3:
            return "pc = _wb_band(pc + ib, 65535)"
        return "R[ra] = (ib == ic)"

    @classmethod
    def _wrap_loki(cls, real_stmt: str, drbg: WraithDRBG, ind: str) -> str:
        decoy = cls._decoy_stmt_a(drbg)
        if drbg.rand_range(0, 2) == 0:
            pred = cls._loki_predicate(drbg, expect_true=True)
            return f"{ind}if {pred} then\n{ind}    {real_stmt}\n{ind}else\n{ind}    {decoy}\n{ind}end"
        pred = cls._loki_predicate(drbg, expect_true=False)
        return f"{ind}if {pred} then\n{ind}    {decoy}\n{ind}else\n{ind}    {real_stmt}\n{ind}end"

    @classmethod
    def _emit_bst_node(
        cls,
        items: list[tuple[int, tuple[VMAOp, ...] | None, int]],
        layout: OpaqueRuntimeLayout,
        drbg: WraithDRBG,
        indent: str,
    ) -> str:
        if len(items) <= 3:
            lines: list[str] = []
            for idx, (h_idx, ops_tup, h_tag) in enumerate(items):
                kw = "if" if idx == 0 else "elseif"
                leaf_ind = indent + "    "
                if ops_tup is None:
                    decoy_body = cls._decoy_handler_body(drbg, leaf_ind)
                    body = f"{decoy_body}\n{leaf_ind}h_can = {h_tag ^ 0x5A5A}"
                elif len(ops_tup) == 1:
                    op_body = cls._handler_body(ops_tup[0], layout, drbg, leaf_ind)
                    body = f"{op_body}\n{leaf_ind}h_can = {h_tag}"
                else:
                    merged_body = cls._merged_super_handler_body(ops_tup, layout, drbg, leaf_ind)
                    body = f"{merged_body}\n{leaf_ind}h_can = {h_tag}"
                lines.append(f"{indent}{kw} h_idx == {h_idx} then\n{body}")
            lines.append(f"{indent}end")
            return "\n".join(lines)

        mid = (len(items) // 2) - 1
        pivot = items[mid][0]
        left_code = cls._emit_bst_node(items[: mid + 1], layout, drbg, indent + "    ")
        right_code = cls._emit_bst_node(items[mid + 1 :], layout, drbg, indent + "    ")
        return f"{indent}if h_idx <= {pivot} then\n{left_code}\n{indent}else\n{right_code}\n{indent}end"

    @classmethod
    def _merged_super_handler_body(
        cls,
        ops_tup: tuple[VMAOp, ...],
        layout: OpaqueRuntimeLayout,
        drbg: WraithDRBG,
        ind: str,
    ) -> str:
        b0 = cls._handler_body(ops_tup[0], layout, drbg, ind + "        ")
        b1 = cls._handler_body(ops_tup[1], layout, drbg, ind + "        ")
        b2 = cls._handler_body(ops_tup[2], layout, drbg, ind + "        ")
        b3 = cls._handler_body(ops_tup[3], layout, drbg, ind + "        ")
        return (
            f"{ind}if d_lane < 2 then\n"
            f"{ind}    if d_lane == 0 then\n"
            f"{b0}\n"
            f"{ind}    else\n"
            f"{b1}\n"
            f"{ind}    end\n"
            f"{ind}else\n"
            f"{ind}    if d_lane == 2 then\n"
            f"{b2}\n"
            f"{ind}    else\n"
            f"{b3}\n"
            f"{ind}    end\n"
            f"{ind}end"
        )

    @classmethod
    def _decoy_handler_body(cls, drbg: WraithDRBG, ind: str) -> str:
        k = drbg.rand_range(0, 6)
        pred = cls._loki_predicate(drbg)
        if k == 0:
            core = "R[ra] = _wb_bxor(_wb_band(ib, 255), ic)"
        elif k == 1:
            core = "R[ra] = (R[rb] == R[rc])"
        elif k == 2:
            core = "ek = _wb_bxor(ek, _wb_rotl32(eff_lo, 3)); pc = ib"
        elif k == 3:
            core = "R[ra] = vma_resolve_const(proto, ic, eff_hi, eff_lo)"
        elif k == 4:
            core = "cells[ra] = cells[rb]"
        else:
            core = "R[ra] = not R[rc]"
        return f"{ind}if {pred} then\n{ind}    {core}\n{ind}else\n{ind}    {cls._decoy_stmt_a(drbg)}\n{ind}end"

    @classmethod
    def _jump_transfer_luau(cls, ind: str) -> str:
        return (
            f"{ind}local j_off = ic * 8\n"
            f"{ind}local j_m0 = _wb_bxor(eff_lo, _wb_rotl32(eff_hi, _wb_band(ic, 15) + 1))\n"
            f"{ind}local j_m1 = _wb_bxor(eff_hi, _wb_rotl32(eff_lo, _wb_band(ic, 15) + 5))\n"
            f"{ind}local t_pc = _wb_bxor(_wb_bru32(jbuf, j_off), ek, j_m0)\n"
            f"{ind}local unb_b = _wb_bxor(ib, _wb_band(_wb_rshift(ek, 11), 65535), _wb_band(eff_hi, 65535))\n"
            f"{ind}local b_mis = _wb_bxor(_wb_band(t_pc, 65535), unb_b)\n"
            f"{ind}ek = _wb_bxor(ek, _wb_bru32(jbuf, j_off + 4), j_m1, b_mis)\n"
            f"{ind}pc = t_pc"
        )

    @classmethod
    def _handler_body(cls, mnem: VMAOp, layout: OpaqueRuntimeLayout, drbg: WraithDRBG, ind: str) -> str:
        t_tag = layout.tuple_tag_key
        t_len = layout.tuple_len_key
        cd_f = layout.cd_flag_key
        cd_r = layout.cd_res_key
        cd_a = layout.cd_args_key
        cd_n = layout.cd_nargs_key

        if mnem == VMAOp.A_LOADK:
            return cls._wrap_loki("R[ra] = vma_resolve_const(proto, ib, eff_lo, eff_hi)", drbg, ind)
        if mnem == VMAOp.A_MOVE:
            return cls._wrap_loki("R[ra] = R[rb]", drbg, ind)
        if mnem == VMAOp.A_BOXCELL:
            return cls._wrap_loki("cells[ra] = _wb_cell_new(R[ra])", drbg, ind)
        if mnem == VMAOp.A_GETCELL:
            return f"{ind}local c = cells[rb]\n{ind}R[ra] = if c ~= nil then _wb_cell_get(c) else R[rb]"
        if mnem == VMAOp.A_SETCELL:
            return f"{ind}local c = cells[ra]\n{ind}if c ~= nil then _wb_cell_set(c, R[rb]) else cells[ra] = _wb_cell_new(R[rb]) end"
        if mnem == VMAOp.A_CLOSESCOPE:
            return cls._wrap_loki("cells[ra] = nil", drbg, ind)
        if mnem == VMAOp.A_ENVGUARD:
            return f"{ind}ek = _wb_bxor(ek, _wb_rotl32(_wb_band(_wb_bxor(_wb_live_guard(ic), ib), 65535), 11))"
        if mnem == VMAOp.A_GETUPVAL:
            return cls._wrap_loki("R[ra] = _wb_cell_get(upvals[ib + 1])", drbg, ind)
        if mnem == VMAOp.A_SETUPVAL:
            return cls._wrap_loki("_wb_cell_set(upvals[ia + 1], R[rb])", drbg, ind)
        if mnem == VMAOp.A_GETENV:
            return cls._wrap_loki("R[ra] = env[vma_resolve_const(proto, ib, eff_lo, eff_hi)]", drbg, ind)
        if mnem == VMAOp.A_SETENV:
            return cls._wrap_loki("env[vma_resolve_const(proto, ib, eff_lo, eff_hi)] = R[ra]", drbg, ind)
        if mnem == VMAOp.A_NEWTBL:
            return cls._wrap_loki("R[ra] = {}", drbg, ind)
        if mnem == VMAOp.A_GETTBL:
            return cls._wrap_loki("R[ra] = R[rb][R[rc]]", drbg, ind)
        if mnem == VMAOp.A_SETTBL:
            return cls._wrap_loki("R[ra][R[rb]] = R[rc]", drbg, ind)
        if mnem == VMAOp.A_APPARR:
            return (
                f"{ind}local tbl = R[ra]\n"
                f"{ind}local val = R[rb]\n"
                f"{ind}local s_idx = _wb_rshift(ic, 1)\n"
                f"{ind}local expand = (_wb_band(ic, 1) == 1)\n"
                f"{ind}if expand and _wb_type(val) == _wb_str_tbl and val[{t_tag}] then\n"
                f"{ind}    for ti = 1, val[{t_len}] do tbl[s_idx + ti - 1] = val[ti] end\n"
                f"{ind}else\n"
                f"{ind}    tbl[s_idx] = val\n"
                f"{ind}end"
            )
        if mnem == VMAOp.A_ADD:
            return cls._wrap_loki("R[ra] = R[rb] + R[rc]", drbg, ind)
        if mnem == VMAOp.A_SUB:
            return cls._wrap_loki("R[ra] = R[rb] - R[rc]", drbg, ind)
        if mnem == VMAOp.A_MUL:
            return cls._wrap_loki("R[ra] = R[rb] * R[rc]", drbg, ind)
        if mnem == VMAOp.A_DIV:
            return cls._wrap_loki("R[ra] = R[rb] / R[rc]", drbg, ind)
        if mnem == VMAOp.A_IDIV:
            return cls._wrap_loki("R[ra] = R[rb] // R[rc]", drbg, ind)
        if mnem == VMAOp.A_MOD:
            return cls._wrap_loki("R[ra] = R[rb] % R[rc]", drbg, ind)
        if mnem == VMAOp.A_POW:
            return cls._wrap_loki("R[ra] = R[rb] ^ R[rc]", drbg, ind)
        if mnem == VMAOp.A_CONCAT:
            return cls._wrap_loki("R[ra] = R[rb] .. R[rc]", drbg, ind)
        if mnem == VMAOp.A_EQ:
            return cls._wrap_loki("R[ra] = (R[rb] == R[rc])", drbg, ind)
        if mnem == VMAOp.A_NE:
            return cls._wrap_loki("R[ra] = (R[rb] ~= R[rc])", drbg, ind)
        if mnem == VMAOp.A_LT:
            return cls._wrap_loki("R[ra] = (R[rb] < R[rc])", drbg, ind)
        if mnem == VMAOp.A_LE:
            return cls._wrap_loki("R[ra] = (R[rb] <= R[rc])", drbg, ind)
        if mnem == VMAOp.A_GT:
            return cls._wrap_loki("R[ra] = (R[rb] > R[rc])", drbg, ind)
        if mnem == VMAOp.A_GE:
            return cls._wrap_loki("R[ra] = (R[rb] >= R[rc])", drbg, ind)
        if mnem == VMAOp.A_NEG:
            return cls._wrap_loki("R[ra] = -R[rb]", drbg, ind)
        if mnem == VMAOp.A_NOT:
            return cls._wrap_loki("R[ra] = not R[rb]", drbg, ind)
        if mnem == VMAOp.A_LEN:
            return cls._wrap_loki("R[ra] = #R[rb]", drbg, ind)
        if mnem == VMAOp.A_JMP:
            return cls._jump_transfer_luau(ind)
        if mnem == VMAOp.A_JMPTRUE:
            return f"{ind}if R[ra] then\n{cls._jump_transfer_luau(ind + '    ')}\n{ind}end"
        if mnem == VMAOp.A_JMPFALSE:
            return f"{ind}if not R[ra] then\n{cls._jump_transfer_luau(ind + '    ')}\n{ind}end"
        if mnem == VMAOp.A_CLOSURE:
            return cls._wrap_loki("R[ra] = Bridge[3](ib, R, cells, upvals, r_bias)", drbg, ind)
        if mnem == VMAOp.A_CALL:
            return (
                f"{ind}local cd = call_descs[ic]\n"
                f"{ind}local cd_m = _wb_bor(_wb_band(_wb_bxor(_wb_band(_wb_rshift(eff_lo, 3), 65535), _wb_band(eff_hi, 65535), _wb_band((ic + 1) * 40503, 65535)), 65535), 1)\n"
                f"{ind}local c_nargs = _wb_bxor(cd[{cd_n}], _wb_band(cd_m * 3 + 17, 65535))\n"
                f"{ind}local c_mult = (_wb_band(_wb_bxor(cd[{cd_f}], _wb_band(cd_m, 255)), 1) == 1)\n"
                f"{ind}local c_res_raw = _wb_bxor(cd[{cd_r}], cd_m)\n"
                f"{ind}local c_res = if c_res_raw == 65535 then -1 else c_res_raw\n"
                f"{ind}local fn = R[rb]\n"
                f"{ind}local args, nargs = Bridge[1](R, cd[{cd_a}], c_nargs, c_mult, r_bias, cd_m)\n"
                f"{ind}local res = _wb_pack(fn(_wb_unpack(args, 1, nargs)))\n"
                f"{ind}if c_res == -1 then\n"
                f"{ind}    res[{t_tag}] = true\n"
                f"{ind}    res[{t_len}] = res.n\n"
                f"{ind}    R[ra] = res\n"
                f"{ind}elseif c_res > 0 then\n"
                f"{ind}    for ri = 1, c_res do R[ra + ri - 1] = res[ri] end\n"
                f"{ind}end"
            )
        if mnem == VMAOp.A_VARARG:
            return (
                f"{ind}if ib == 65535 then\n"
                f"{ind}    local vn = varargs[{t_len}]\n"
                f"{ind}    local t = {{ [{t_tag}] = true, [{t_len}] = vn }}\n"
                f"{ind}    for vi = 1, vn do t[vi] = varargs[vi] end\n"
                f"{ind}    R[ra] = t\n"
                f"{ind}else\n"
                f"{ind}    for vi = 1, ib do R[ra + vi - 1] = varargs[vi] end\n"
                f"{ind}end"
            )
        if mnem == VMAOp.A_PREPITER:
            return (
                f"{ind}local cd = call_descs[ib]\n"
                f"{ind}local cd_m = _wb_bor(_wb_band(_wb_bxor(_wb_band(_wb_rshift(eff_lo, 3), 65535), _wb_band(eff_hi, 65535), _wb_band((ib + 1) * 40503, 65535)), 65535), 1)\n"
                f"{ind}local enc_a = cd[{cd_a}]\n"
                f"{ind}local r0 = R[r_bias + _wb_bxor(enc_a[1], _wb_band(cd_m + 31, 65535))]\n"
                f"{ind}local r1 = R[r_bias + _wb_bxor(enc_a[2], _wb_band(cd_m + 62, 65535))]\n"
                f"{ind}local r2 = R[r_bias + _wb_bxor(enc_a[3], _wb_band(cd_m + 93, 65535))]\n"
                f"{ind}local f, s, c = Bridge[4](r0, r1, r2)\n"
                f"{ind}R[ra], R[ra + 1], R[ra + 2] = f, s, c"
            )
        if mnem == VMAOp.A_RET:
            return (
                f"{ind}local cd = call_descs[ib]\n"
                f"{ind}local cd_m = _wb_bor(_wb_band(_wb_bxor(_wb_band(_wb_rshift(eff_lo, 3), 65535), _wb_band(eff_hi, 65535), _wb_band((ib + 1) * 40503, 65535)), 65535), 1)\n"
                f"{ind}local c_nargs = _wb_bxor(cd[{cd_n}], _wb_band(cd_m * 3 + 17, 65535))\n"
                f"{ind}_ret_vals, _ret_cnt = Bridge[1](R, cd[{cd_a}], c_nargs, ic == 1, r_bias, cd_m)\n"
                f"{ind}_ret_flag = true"
            )
        if mnem == VMAOp.A_FMA:
            return cls._wrap_loki("R[ra] = R[ra] * R[rb] + R[rc]", drbg, ind)
        if mnem == VMAOp.A_FMS:
            return cls._wrap_loki("R[ra] = R[ra] * R[rb] - R[rc]", drbg, ind)
        if mnem == VMAOp.A_GETTBLK:
            return cls._wrap_loki("R[ra] = R[rb][vma_resolve_const(proto, ic, eff_lo, eff_hi)]", drbg, ind)
        if mnem == VMAOp.A_SETTBLK:
            return cls._wrap_loki("R[ra][vma_resolve_const(proto, ib, eff_lo, eff_hi)] = R[rc]", drbg, ind)
        if mnem == VMAOp.A_NEZERO:
            return cls._wrap_loki("R[ra] = (R[rb] ~= 0)", drbg, ind)
        if mnem == VMAOp.A_ADD_NUM:
            return cls._wrap_loki("local lv, rv = R[rb], R[rc]; R[ra] = (lv - (-rv)) * 1", drbg, ind)
        if mnem == VMAOp.A_SUB_NUM:
            return cls._wrap_loki("local lv, rv = R[rb], R[rc]; R[ra] = (lv + (-rv)) * 1", drbg, ind)
        if mnem == VMAOp.A_MUL_NUM:
            return cls._wrap_loki("local lv, rv = R[rb], R[rc]; R[ra] = (lv * rv) * 1", drbg, ind)
        if mnem == VMAOp.A_DIV_NUM:
            return cls._wrap_loki("local lv, rv = R[rb], R[rc]; R[ra] = (lv / rv) * 1", drbg, ind)
        if mnem == VMAOp.A_LT_NUM:
            return cls._wrap_loki("R[ra] = ((R[rb] - R[rc]) < 0)", drbg, ind)
        if mnem == VMAOp.A_LE_NUM:
            return cls._wrap_loki("R[ra] = ((R[rb] - R[rc]) <= 0)", drbg, ind)
        if mnem == VMAOp.A_EQ_PRIM:
            return cls._wrap_loki("R[ra] = _wb_raweq(R[rb], R[rc])", drbg, ind)
        if mnem == VMAOp.A_CONCAT_STR:
            return cls._wrap_loki("R[ra] = R[rb] .. R[rc]", drbg, ind)
        if mnem == VMAOp.A_ADDK:
            return cls._wrap_loki("R[ra] = R[rb] + vma_resolve_const(proto, ic, eff_lo, eff_hi)", drbg, ind)
        if mnem == VMAOp.A_SUBK:
            return cls._wrap_loki("R[ra] = R[rb] - vma_resolve_const(proto, ic, eff_lo, eff_hi)", drbg, ind)
        if mnem == VMAOp.A_MULK:
            return cls._wrap_loki("R[ra] = R[rb] * vma_resolve_const(proto, ic, eff_lo, eff_hi)", drbg, ind)
        if mnem == VMAOp.A_EQJMP:
            return (
                f"{ind}local rl = r_bias + _wb_band(ia, 255)\n"
                f"{ind}local rr = r_bias + _wb_rshift(ia, 8)\n"
                f"{ind}if R[rl] == R[rr] then\n"
                f"{cls._jump_transfer_luau(ind + '    ')}\n"
                f"{ind}end"
            )
        if mnem == VMAOp.A_LTJMP:
            return (
                f"{ind}local rl = r_bias + _wb_band(ia, 255)\n"
                f"{ind}local rr = r_bias + _wb_rshift(ia, 8)\n"
                f"{ind}if R[rl] < R[rr] then\n"
                f"{cls._jump_transfer_luau(ind + '    ')}\n"
                f"{ind}end"
            )
        if mnem == VMAOp.A_LEJMP:
            return (
                f"{ind}local rl = r_bias + _wb_band(ia, 255)\n"
                f"{ind}local rr = r_bias + _wb_rshift(ia, 8)\n"
                f"{ind}if R[rl] <= R[rr] then\n"
                f"{cls._jump_transfer_luau(ind + '    ')}\n"
                f"{ind}end"
            )
        if mnem == VMAOp.A_NEJMP:
            return (
                f"{ind}local rl = r_bias + _wb_band(ia, 255)\n"
                f"{ind}local rr = r_bias + _wb_rshift(ia, 8)\n"
                f"{ind}if R[rl] ~= R[rr] then\n"
                f"{cls._jump_transfer_luau(ind + '    ')}\n"
                f"{ind}end"
            )
        if mnem == VMAOp.A_DIVK:
            return cls._wrap_loki("R[ra] = R[rb] / vma_resolve_const(proto, ic, eff_lo, eff_hi)", drbg, ind)
        raise ValueError(f"Unhandled VMAOp {mnem}")
