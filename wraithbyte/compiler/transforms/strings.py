from dataclasses import replace
import struct

from wraithbyte.compiler.ast import (
    Block,
    CallExpr,
    Expr,
    FunctionExpr,
    InterpolatedStringExpr,
    Program,
    ReturnStmt,
    Stmt,
    StringLiteral,
    TableConstructorExpr,
    TableField,
    UnaryExpr,
)
from wraithbyte.compiler.parser import LuauParser
from wraithbyte.compiler.transforms.ast_rewriter import (
    SYNTH_SPAN,
    bin_op,
    ident,
    map_expr_children,
    map_stmt_children,
    num_lit,
    un_op,
)
from wraithbyte.diversification import WraithDRBG
from wraithbyte.security.crypto import rotl8


def _extract_outer_iife(program: Program) -> tuple[ReturnStmt, CallExpr, int, FunctionExpr] | None:
    stmts = program.body.statements
    if len(stmts) != 1 or not isinstance(stmts[0], ReturnStmt):
        return None
    ret = stmts[0]
    if len(ret.values) != 1 or not isinstance(ret.values[0], CallExpr):
        return None
    call = ret.values[0]
    callee = call.callee
    parens = 0
    while isinstance(callee, UnaryExpr) and callee.op == "()":
        parens += 1
        callee = callee.operand
    if isinstance(callee, FunctionExpr):
        return ret, call, parens, callee
    return None


class ShardedStringVaultTransform:
    MIN_UNIQUE_STRINGS = 16
    MIN_TOTAL_BYTES = 256

    def __init__(
        self,
        seed: bytes,
        num_shards: int = 3,
        max_string_len: int = 512,
    ) -> None:
        self.drbg = WraithDRBG(seed, "SHARDED_STRING_VAULT_V3")
        self.num_shards = max(2, min(num_shards, 6))
        self.max_string_len = max_string_len
        self._strings: list[str] = []
        self._str_to_id: dict[str, int] = {}
        self._fn_name = f"_wb_sv_{self.drbg.rand_range(1000, 9999)}"
        self._sbox = self.drbg.shuffle(list(range(256)))
        self._inv_sbox = [0] * 256
        for idx, val in enumerate(self._sbox):
            self._inv_sbox[val] = idx
        self._frag_pool: list[bytes] = []
        self._frag_index: dict[bytes, int] = {}
        self._shard_keys: list[tuple[int, int, int, int]] = [
            (
                (self.drbg.rand_range(17, 120) * 2 + 1) & 0xFF,
                self.drbg.rand_range(11, 251),
                self.drbg.rand_range(1, 7),
                self.drbg.rand_range(29, 241),
            )
            for _ in range(self.num_shards)
        ]
        self._mac_iv = (self.drbg.rand_u32() | 0x05050505) & 0xFFFFFFFF
        self._mac_mlo = (self.drbg.rand_range(131, 1999) * 2 + 1) & 0xFFFF
        if self._mac_mlo == 403:
            self._mac_mlo = 409
        self._mac_sh = (1 << self.drbg.rand_range(6, 11)) & 0xFFFF

        self._cal_odd = self.drbg.rand_range(29, 491) * 2 + 1
        self._cal_sub = self.drbg.rand_range(1021, 65497) * 2 + 1
        fval = -(self._cal_odd / 16.0) - (self._cal_sub / 4294967296.0)
        ulo, uhi = struct.unpack("<II", struct.pack("<d", fval))

        self._co_s = self.drbg.rand_range(23, 97)
        self._co_m1 = self.drbg.rand_range(5, 19)
        self._co_k1 = self.drbg.rand_range(11, 79)
        self._co_m2 = self.drbg.rand_range(7, 23)
        self._co_k2 = self.drbg.rand_range(13, 89)
        w1 = self._co_s * self._co_m1 + self._co_k1
        w2 = (self._co_s + w1) * self._co_m2 + self._co_k2

        self._xp_s = self.drbg.rand_range(31, 149)
        self._xp_m = self.drbg.rand_range(9, 27)
        self._xp_k = self.drbg.rand_range(17, 97)
        xr = self._xp_s * self._xp_m + self._xp_k

        refl = 7 * 13 + 6 * 11 + 5
        self._vk0 = (((ulo % 251) + w1 + refl) % 256) | 1
        self._vk1 = (((uhi % 251) + w2 + xr) % 256)
        self._vk_id = ((ulo % 997) + w2 + xr + refl) % 4093 + 173
        self._arg_mult = self.drbg.rand_range(53, 293)

    def _below_threshold(self) -> bool:
        if len(self._strings) < self.MIN_UNIQUE_STRINGS:
            return True
        total = sum(len(s.encode("utf-8")) for s in self._strings)
        return total < self.MIN_TOTAL_BYTES

    def transform_program(self, program: Program) -> Program:
        iife = _extract_outer_iife(program)
        if iife is not None:
            ret, call, parens, fn = iife
            desugared_body = self._desugar_interpolated_block(fn.body)
            rewritten_body = self._rewrite_strings_block(desugared_body)
            if not self._strings or self._below_threshold():
                return program
            vault_stmts = self._build_vault_prelude_stmts()
            merged_body = Block(
                span=rewritten_body.span,
                statements=tuple(vault_stmts) + rewritten_body.statements,
            )
            new_fn: Expr = FunctionExpr(
                span=fn.span,
                params=fn.params,
                is_vararg=fn.is_vararg,
                body=merged_body,
                debug_name=fn.debug_name,
                param_types=fn.param_types,
                return_type=fn.return_type,
            )
            for _ in range(parens):
                new_fn = un_op("()", new_fn)
            new_call = CallExpr(span=call.span, callee=new_fn, args=call.args)
            new_ret = ReturnStmt(span=ret.span, values=(new_call,))
            return replace(program, body=Block(span=program.body.span, statements=(new_ret,)))

        desugared_body = self._desugar_interpolated_block(program.body)
        rewritten_body = self._rewrite_strings_block(desugared_body)
        if not self._strings or self._below_threshold():
            return program

        vault_stmts = self._build_vault_prelude_stmts()
        combined = tuple(vault_stmts) + rewritten_body.statements
        return Program(
            span=program.span,
            body=Block(span=program.body.span, statements=combined),
            source_name=program.source_name,
            source_sha256=program.source_sha256,
        )

    def _desugar_interpolated_block(self, block: Block) -> Block:
        stmts = [
            map_stmt_children(s, self._desugar_interpolated_expr, self._desugar_interpolated_block)
            for s in block.statements
        ]
        return Block(span=block.span, statements=tuple(stmts))

    def _desugar_interpolated_expr(self, expr: Expr) -> Expr:
        mapped = map_expr_children(expr, self._desugar_interpolated_expr, self._desugar_interpolated_block)
        if not isinstance(mapped, InterpolatedStringExpr):
            return mapped

        parts: list[Expr] = []
        for idx, seg in enumerate(mapped.segments):
            if seg:
                parts.append(StringLiteral(span=SYNTH_SPAN, value=seg))
            if idx < len(mapped.expressions):
                sub_e = mapped.expressions[idx]
                parts.append(
                    CallExpr(
                        span=SYNTH_SPAN,
                        callee=ident("tostring"),
                        args=(sub_e,),
                    )
                )
        if not parts:
            return StringLiteral(span=SYNTH_SPAN, value="")
        acc = parts[0]
        for nxt in parts[1:]:
            acc = bin_op("..", acc, nxt)
        return acc

    def _register_string(self, s: str) -> int:
        if s in self._str_to_id:
            return self._str_to_id[s]
        sid = len(self._strings) + 1
        self._strings.append(s)
        self._str_to_id[s] = sid
        return sid

    def _rewrite_strings_block(self, block: Block) -> Block:
        stmts = [
            map_stmt_children(s, self._rewrite_strings_expr, self._rewrite_strings_block)
            for s in block.statements
        ]
        return Block(span=block.span, statements=tuple(stmts))

    def _rewrite_strings_expr(self, expr: Expr) -> Expr:
        if isinstance(expr, TableConstructorExpr):
            new_fields: list[TableField] = []
            for f in expr.fields:
                new_k = f.key
                if new_k is not None and not isinstance(new_k, StringLiteral):
                    new_k = self._rewrite_strings_expr(new_k)
                new_v = self._rewrite_strings_expr(f.value)
                new_fields.append(TableField(span=f.span, key=new_k, value=new_v))
            return TableConstructorExpr(span=expr.span, fields=tuple(new_fields))

        mapped = map_expr_children(expr, self._rewrite_strings_expr, self._rewrite_strings_block)
        if isinstance(mapped, StringLiteral):
            if len(mapped.value) > self.max_string_len:
                return mapped
            sid = self._register_string(mapped.value)
            call_salt = self.drbg.rand_range(11, 241)
            masked_arg = sid + call_salt * self._arg_mult + self._vk_id
            return CallExpr(
                span=SYNTH_SPAN,
                callee=ident(self._fn_name),
                args=(num_lit(masked_arg, self.drbg, True), num_lit(call_salt, self.drbg, True)),
            )
        return mapped

    def _intern_fragment(self, chunk: bytes) -> int:
        hit = self._frag_index.get(chunk)
        if hit is not None:
            return hit
        fid = len(self._frag_pool) + 1
        self._frag_pool.append(chunk)
        self._frag_index[chunk] = fid
        return fid

    def _encrypt_fragment(self, raw: bytes, shard_idx: int, slot_salt: int) -> tuple[list[int], int]:
        mult_k, add_k, rot_k, iv_k = self._shard_keys[shard_idx]
        st = (iv_k ^ (slot_salt & 0xFF)) & 0xFF
        mac = (self._mac_iv ^ slot_salt ^ (shard_idx * 4099)) & 0xFFFFFFFF
        full_mult = ((self._mac_sh << 16) | self._mac_mlo) & 0xFFFFFFFF
        out: list[int] = []
        for i, b in enumerate(raw):
            sb = self._sbox[b]
            ks = (st * mult_k + add_k + i * 19) & 0xFF
            r = (rot_k + i + (st & 3)) & 7
            ct = (rotl8(sb ^ ks, r) + st) & 0xFF
            out.append(ct)
            st = (st ^ ct ^ ((b * 7 + i + 3) & 0xFF)) & 0xFF
            mac = (((mac ^ b ^ (ct << 8)) * full_mult) + i + 1) & 0xFFFFFFFF
        return out, mac

    def _build_vault_prelude_stmts(self) -> tuple[Stmt, ...]:
        recipes: list[list[tuple[int, int]]] = []
        for s in self._strings:
            raw = s.encode("utf-8")
            if not raw:
                recipes.append([])
                continue
            pos = 0
            steps: list[tuple[int, int]] = []
            while pos < len(raw):
                rem = len(raw) - pos
                clen = rem if rem <= 3 else self.drbg.rand_range(2, min(6, rem) + 1)
                fid = self._intern_fragment(raw[pos : pos + clen])
                mask = self.drbg.rand_range(1, 32000)
                steps.append((fid ^ mask ^ (self._vk_id & 0x7FF), mask))
                pos += clen
            recipes.append(steps)

        for _ in range(3):
            dlen = self.drbg.rand_range(2, 6)
            decoy = bytes(self.drbg.rand_range(33, 126) for _ in range(dlen))
            self._intern_fragment(decoy)

        shards: list[list[tuple[list[int], int, int]]] = [[] for _ in range(self.num_shards)]
        frag_loc_map: list[tuple[int, int]] = []
        for chunk in self._frag_pool:
            sh_idx = self.drbg.rand_range(0, self.num_shards)
            salt = self.drbg.rand_range(17, 65000)
            ct_arr, mac = self._encrypt_fragment(chunk, sh_idx, salt)
            shards[sh_idx].append((ct_arr, salt, mac))
            frag_loc_map.append((sh_idx + 1, len(shards[sh_idx])))

        shard_strs: list[str] = []
        for sh_list in shards:
            entries = [
                "{{" + ",".join(str(b) for b in arr) + f"}},{salt},{mac}}}"
                for arr, salt, mac in sh_list
            ]
            shard_strs.append("{" + ",".join(entries) + "}")
        shards_luau = "{" + ",".join(shard_strs) + "}"

        floc_luau = "{" + ",".join(f"{{{sh_i},{sl_i}}}" for sh_i, sl_i in frag_loc_map) + "}"
        rec_strs: list[str] = []
        for steps in recipes:
            st_s = ",".join(f"{{{m_id},{msk}}}" for m_id, msk in steps)
            rec_strs.append("{" + st_s + "}")
        recipes_luau = "{" + ",".join(rec_strs) + "}"

        masked_keys = [
            (
                m ^ self._vk0,
                a ^ self._vk1,
                r ^ (self._vk0 & 7),
                iv ^ self._vk1,
            )
            for m, a, r, iv in self._shard_keys
        ]
        keys_luau = "{" + ",".join(f"{{{m},{a},{r},{iv}}}" for m, a, r, iv in masked_keys) + "}"
        sbox_bias = self._vk1 & 0xFF
        masked_isbox = [self._inv_sbox[i] ^ sbox_bias for i in range(256)]
        inv_sbox_luau = "{[0]=" + str(masked_isbox[0]) + "," + ",".join(str(masked_isbox[i]) for i in range(1, 256)) + "}"

        luau_src = f"""
local _wb_v_shards = {shards_luau}
local _wb_v_floc = {floc_luau}
local _wb_v_recipes = {recipes_luau}
local _wb_v_keys = {keys_luau}
local _wb_v_isbox = {inv_sbox_luau}
local _wb_v_fcache = {{}}
local _wb_v_scache = {{}}
local _wb_v_nx = {{}}
for _a = 0, 15 do
    local _r = {{}}
    for _b = 0, 15 do
        local _x, _y, _v, _p = _a, _b, 0, 1
        for _ = 1, 4 do
            if (_x % 2) ~= (_y % 2) then _v += _p end
            _x //= 2
            _y //= 2
            _p *= 2
        end
        _r[_b] = _v
    end
    _wb_v_nx[_a] = _r
end
local _wb_v_p2 = {{ [0] = 1 }}
for _i = 1, 16 do _wb_v_p2[_i] = _wb_v_p2[_i - 1] * 2 end
local function _wb_v_xor2(a, b)
    local x = a % 4294967296
    local y = b % 4294967296
    local res, mul = 0, 1
    for _ = 1, 8 do
        local nx, ny = x % 16, y % 16
        res += _wb_v_nx[nx][ny] * mul
        x = (x - nx) / 16
        y = (y - ny) / 16
        mul *= 16
    end
    return res
end
local function _wb_v_xor3(a, b, c)
    return _wb_v_xor2(_wb_v_xor2(a, b), c)
end
local _wb_vk0, _wb_vk1, _wb_vkid = 0, 0, 0
do
    local _t0 = type(0)
    local _tb = type(true)
    local _tt = type({{}})
    local _bf = buffer.create(8)
    buffer.writef64(_bf, 0, (-{self._cal_odd} / 16) - ({self._cal_sub} / 4294967296))
    local _lo = buffer.readu32(_bf, 0)
    local _hi = buffer.readu32(_bf, 4)
    buffer.fill(_bf, 0, 0)
    local _cw = coroutine.wrap(function(_x)
        local _y = coroutine.yield(_x * {self._co_m1} + {self._co_k1})
        return (_x + _y) * {self._co_m2} + {self._co_k2}
    end)
    local _w1 = _cw({self._co_s})
    local _w2 = _cw(_w1)
    local _xr = 0
    xpcall(function() error({self._xp_s}, 0) end, function(_e)
        if type(_e) == _t0 then
            _xr = _e * {self._xp_m} + {self._xp_k}
        end
    end)
    local _rf = #_tb * 13 + #_t0 * 11 + #_tt
    if not rawequal({{}}, {{}}) then
        local _r0 = ((_lo % 251) + _w1 + _rf) % 256
        _wb_vk0 = if (_r0 % 2) == 0 then _r0 + 1 else _r0
        _wb_vk1 = ((_hi % 251) + _w2 + _xr) % 256
        _wb_vkid = ((_lo % 997) + _w2 + _xr + _rf) % 4093 + 173
    end
end
local function _wb_v_getf(fid)
    local fhit = _wb_v_fcache[fid]
    if fhit ~= nil then
        return fhit
    end
    local loc = _wb_v_floc[fid]
    if not loc then
        return buffer.readstring(buffer.create(0), 0, 0)
    end
    local sh_i = loc[1]
    local item = _wb_v_shards[sh_i][loc[2]]
    local arr, salt, exp_mac = item[1], item[2], item[3]
    local k = _wb_v_keys[sh_i]
    local m_k = _wb_v_xor2(k[1], _wb_vk0)
    local a_k = _wb_v_xor2(k[2], _wb_vk1)
    local r_k = _wb_v_xor2(k[3], _wb_vk0 % 8)
    local iv_k = _wb_v_xor2(k[4], _wb_vk1)
    local st = _wb_v_xor2(iv_k, salt % 256) % 256
    local mac = _wb_v_xor3({self._mac_iv}, salt, (sh_i - 1) * 4099)
    local alen = #arr
    local bf = buffer.create(alen)
    for i = 1, alen do
        local ct = arr[i]
        local ks = (st * m_k + a_k + (i - 1) * 19) % 256
        local r = (r_k + (i - 1) + (st % 4)) % 8
        local unadd = (ct - st) % 256
        local unrot = if r == 0 then unadd else (((unadd - (unadd % _wb_v_p2[r])) / _wb_v_p2[r]) + ((unadd * _wb_v_p2[8 - r]) % 256)) % 256
        local b = _wb_v_xor2(_wb_v_isbox[_wb_v_xor2(unrot, ks)], _wb_vk1)
        buffer.writeu8(bf, i - 1, b)
        st = _wb_v_xor3(st, ct, (b * 7 + (i - 1) + 3) % 256) % 256
        local x = _wb_v_xor3(mac, b, ct * 256)
        local xlo = x % 65536
        local xhi = (x - xlo) / 65536
        local lo = xlo * {self._mac_mlo}
        local hi = ((xhi * {self._mac_mlo} + xlo * {self._mac_sh}) % 65536) * 65536
        mac = (lo + hi + i) % 4294967296
    end
    if mac ~= exp_mac then
        buffer.fill(bf, 0, 0)
        return buffer.readstring(buffer.create(0), 0, 0)
    end
    local fstr = buffer.readstring(bf, 0, alen)
    buffer.fill(bf, 0, 0)
    _wb_v_fcache[fid] = fstr
    return fstr
end
local function {self._fn_name}(m_arg, c_salt)
    local idx = m_arg - c_salt * {self._arg_mult} - _wb_vkid
    local hit = _wb_v_scache[idx]
    if hit ~= nil then
        return hit
    end
    local rec = _wb_v_recipes[idx]
    if not rec then
        return buffer.readstring(buffer.create(0), 0, 0)
    end
    local nrec = #rec
    if nrec == 0 then
        local emp = buffer.readstring(buffer.create(0), 0, 0)
        _wb_v_scache[idx] = emp
        return emp
    end
    local vmask = _wb_vkid % 2048
    local parts = {{}}
    local tot = 0
    for i = 1, nrec do
        local step = rec[i]
        local ps = _wb_v_getf(_wb_v_xor3(step[1], step[2], vmask))
        parts[i] = ps
        tot += #ps
    end
    local bf = buffer.create(tot)
    local off = 0
    for i = 1, nrec do
        local ps = parts[i]
        if #ps > 0 then
            buffer.writestring(bf, off, ps)
            off += #ps
        end
    end
    local res = buffer.readstring(bf, 0, tot)
    buffer.fill(bf, 0, 0)
    _wb_v_scache[idx] = res
    return res
end
"""
        parsed = LuauParser.parse_source(luau_src, file_name="<string_vault.luau>")
        return parsed.body.statements
