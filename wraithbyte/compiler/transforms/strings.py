from wraithbyte.compiler.ast import (
    Block,
    CallExpr,
    Expr,
    FieldExpr,
    IndexExpr,
    InterpolatedStringExpr,
    LocalAssignStmt,
    Program,
    Stmt,
    StringLiteral,
    TableConstructorExpr,
    TableField,
)
from wraithbyte.compiler.parser import LuauParser
from wraithbyte.compiler.transforms.ast_rewriter import (
    SYNTH_SPAN,
    bin_op,
    ident,
    map_expr_children,
    map_stmt_children,
    num_lit,
)
from wraithbyte.diversification import WraithDRBG


class ShardedStringVaultTransform:
    def __init__(self, seed: bytes, num_shards: int = 3) -> None:
        self.drbg = WraithDRBG(seed, "SHARDED_STRING_VAULT_V1")
        self.num_shards = max(2, min(num_shards, 5))
        self._strings: list[str] = []
        self._str_to_id: dict[str, int] = {}
        self._fn_name = f"_wb_sv_{self.drbg.rand_range(1000, 9999)}"
        self._shard_keys: list[tuple[int, int, int]] = [
            (
                (self.drbg.rand_range(15, 120) * 2 + 1) & 0xFF,
                self.drbg.rand_range(7, 251),
                self.drbg.rand_range(1, 7),
            )
            for _ in range(self.num_shards)
        ]

    def transform_program(self, program: Program) -> Program:
        desugared_body = self._desugar_interpolated_block(program.body)
        rewritten_body = self._rewrite_strings_block(desugared_body)
        if not self._strings:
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
            sid = self._register_string(mapped.value)
            return CallExpr(
                span=SYNTH_SPAN,
                callee=ident(self._fn_name),
                args=(num_lit(sid, self.drbg, True),),
            )
        return mapped

    def _encrypt_bytes(self, raw: bytes, shard_idx: int) -> list[int]:
        mult_k, add_k, rot_k = self._shard_keys[shard_idx]
        out: list[int] = []
        for i, b in enumerate(raw):
            ks = (i * mult_k + add_k) & 0xFF
            x = b ^ ks
            rot = ((x << rot_k) | (x >> (8 - rot_k))) & 0xFF
            out.append(rot)
        return out

    def _build_vault_prelude_stmts(self) -> tuple[Stmt, ...]:
        shards: list[list[list[int]]] = [[] for _ in range(self.num_shards)]
        loc_map: list[tuple[int, int]] = []

        for s in self._strings:
            sh_idx = self.drbg.rand_range(0, self.num_shards)
            enc = self._encrypt_bytes(s.encode("utf-8"), sh_idx)
            shards[sh_idx].append(enc)
            slot_idx = len(shards[sh_idx])
            loc_map.append((sh_idx + 1, slot_idx))

        shard_strs: list[str] = []
        for sh_list in shards:
            entries = ["{" + ",".join(str(b) for b in arr) + "}" for arr in sh_list]
            shard_strs.append("{" + ",".join(entries) + "}")
        shards_luau = "{" + ",".join(shard_strs) + "}"

        map_entries = [f"{{{sh_i},{sl_i}}}" for sh_i, sl_i in loc_map]
        map_luau = "{" + ",".join(map_entries) + "}"

        keys_entries = [f"{{{m},{a},{r}}}" for m, a, r in self._shard_keys]
        keys_luau = "{" + ",".join(keys_entries) + "}"

        luau_src = f"""
local _wb_v_shards = {shards_luau}
local _wb_v_map = {map_luau}
local _wb_v_keys = {keys_luau}
local _wb_v_cache = {{}}
local function {self._fn_name}(idx)
    local hit = _wb_v_cache[idx]
    if hit ~= nil then
        return hit
    end
    local loc = _wb_v_map[idx]
    if not loc then
        return ""
    end
    local sh_i = loc[1]
    local arr = _wb_v_shards[sh_i][loc[2]]
    local k = _wb_v_keys[sh_i]
    local m_k, a_k, r_k = k[1], k[2], k[3]
    local out = {{}}
    for i = 1, #arr do
        local v = arr[i]
        local unrot = bit32.band(bit32.bor(bit32.rshift(v, r_k), bit32.lshift(v, 8 - r_k)), 255)
        local ks = ((i - 1) * m_k + a_k) % 256
        out[i] = string.char(bit32.bxor(unrot, ks))
    end
    local res = table.concat(out)
    _wb_v_cache[idx] = res
    return res
end
"""
        parsed = LuauParser.parse_source(luau_src, file_name="<string_vault.luau>")
        return parsed.body.statements
