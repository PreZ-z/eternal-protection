from __future__ import annotations

from collections import deque

from wraithbyte.compiler.ir.nodes import (
    IRConstantKind,
    IRFunctionProto,
    IRInstruction,
    IRModule,
    IROp,
    IRValueType,
)


def normalize_luau_type(raw: str | None) -> IRValueType:
    if not raw:
        return IRValueType.UNKNOWN
    cleaned = raw.strip().lower()
    if cleaned.endswith("?"):
        return IRValueType.DYNAMIC
    if "|" in cleaned or "&" in cleaned:
        return IRValueType.DYNAMIC
    if cleaned in ("number", "int", "integer", "float", "double"):
        return IRValueType.NUMBER
    if cleaned == "string":
        return IRValueType.STRING
    if cleaned in ("boolean", "bool"):
        return IRValueType.BOOL
    if cleaned == "nil":
        return IRValueType.NIL
    if cleaned.startswith("{") or cleaned == "table":
        return IRValueType.TABLE
    if "->" in cleaned or cleaned == "function":
        return IRValueType.CLOSURE
    return IRValueType.DYNAMIC


def _join_types(a: IRValueType, b: IRValueType) -> IRValueType:
    if a == IRValueType.UNKNOWN:
        return b
    if b == IRValueType.UNKNOWN:
        return a
    if a == b:
        return a
    return IRValueType.DYNAMIC


class WraithTypeInferencePass:
    def run_module(self, module: IRModule) -> None:
        for proto in module.functions:
            self.run_proto(proto)

    def run_proto(self, proto: IRFunctionProto) -> dict[tuple[int, int], IRValueType]:
        block_map = {b.block_id: b for b in proto.blocks}
        entry_types: dict[int, dict[int, IRValueType]] = {b.block_id: {} for b in proto.blocks}

        if proto.blocks:
            init_map: dict[int, IRValueType] = {}
            for slot, raw_t in proto.slot_types.items():
                if slot < proto.num_params:
                    nt = normalize_luau_type(raw_t)
                    if nt != IRValueType.UNKNOWN:
                        init_map[slot] = nt
            entry_types[proto.blocks[0].block_id] = init_map

        worklist = deque([proto.blocks[0].block_id] if proto.blocks else [])
        visited: set[int] = set()

        while worklist:
            bid = worklist.popleft()
            blk = block_map.get(bid)
            if blk is None:
                continue

            cur = dict(entry_types[bid])
            for inst in blk.instructions:
                self._transfer_inst(proto, inst, cur)

            for succ_id in blk.successors:
                if succ_id not in entry_types:
                    continue
                if succ_id not in visited:
                    entry_types[succ_id] = dict(cur)
                    visited.add(succ_id)
                    worklist.append(succ_id)
                else:
                    old = entry_types[succ_id]
                    merged: dict[int, IRValueType] = {}
                    changed = False
                    for s in set(old.keys()) | set(cur.keys()):
                        t_old = old.get(s, IRValueType.UNKNOWN)
                        t_cur = cur.get(s, IRValueType.UNKNOWN)
                        t_join = _join_types(t_old, t_cur)
                        merged[s] = t_join
                        if t_join != t_old:
                            changed = True
                    if changed:
                        entry_types[succ_id] = merged
                        worklist.append(succ_id)

        slot_summary: dict[int, IRValueType] = {}
        for blk in proto.blocks:
            cur = dict(entry_types[blk.block_id])
            rewritten: list[IRInstruction] = []
            for inst in blk.instructions:
                hint = self._compute_inst_hint(proto, inst, cur)
                self._transfer_inst(proto, inst, cur)
                for s, tv in cur.items():
                    slot_summary[s] = _join_types(slot_summary.get(s, IRValueType.UNKNOWN), tv)
                if hint != inst.type_hint:
                    rewritten.append(
                        IRInstruction(
                            op=inst.op,
                            dst=inst.dst,
                            args=inst.args,
                            span=inst.span,
                            type_hint=hint,
                        )
                    )
                else:
                    rewritten.append(inst)
            blk.instructions = rewritten

        for s, tv in slot_summary.items():
            if tv not in (IRValueType.UNKNOWN, IRValueType.DYNAMIC):
                proto.slot_types[s] = tv.value

        out: dict[tuple[int, int], IRValueType] = {}
        for bid, st in entry_types.items():
            for s, tv in st.items():
                out[(bid, s)] = tv
        return out

    def _compute_inst_hint(
        self,
        proto: IRFunctionProto,
        inst: IRInstruction,
        cur: dict[int, IRValueType],
    ) -> str:
        op = inst.op
        if op == IROp.BINARY_OP:
            bcode, lhs, rhs = inst.args
            lt = cur.get(lhs, IRValueType.UNKNOWN)
            rt = cur.get(rhs, IRValueType.UNKNOWN)
            if bcode in ("ADD", "SUB", "MUL", "DIV", "IDIV", "MOD", "POW", "LT", "LE", "GT", "GE"):
                if lt == IRValueType.NUMBER and rt == IRValueType.NUMBER:
                    return "NUM"
            elif bcode == "CONCAT":
                if lt == IRValueType.STRING and rt == IRValueType.STRING:
                    return "STR"
            elif bcode in ("EQ", "NE"):
                prim = {IRValueType.NUMBER, IRValueType.STRING, IRValueType.BOOL, IRValueType.NIL}
                if lt in prim and rt in prim:
                    return "PRIM"
        elif op == IROp.UNARY_OP:
            ucode, operand = inst.args
            ot = cur.get(operand, IRValueType.UNKNOWN)
            if ucode == "NEG" and ot == IRValueType.NUMBER:
                return "NUM"
            if ucode == "LEN" and ot == IRValueType.STRING:
                return "STR"
            if ucode == "NOT":
                return "BOOL"
        elif op == IROp.LOAD_CONST:
            (k_idx,) = inst.args
            if 0 <= k_idx < len(proto.constants):
                ck = proto.constants[k_idx].kind
                if ck == IRConstantKind.NUMBER:
                    return "NUM"
                if ck == IRConstantKind.STRING:
                    return "STR"
                if ck == IRConstantKind.BOOL:
                    return "BOOL"
                if ck == IRConstantKind.NIL:
                    return "NIL"
        return inst.type_hint if inst.type_hint != "ANY" else "ANY"

    def _transfer_inst(
        self,
        proto: IRFunctionProto,
        inst: IRInstruction,
        cur: dict[int, IRValueType],
    ) -> None:
        op = inst.op
        dst = inst.dst

        if op == IROp.LOAD_CONST and dst is not None:
            (k_idx,) = inst.args
            if 0 <= k_idx < len(proto.constants):
                ck = proto.constants[k_idx].kind
                if ck == IRConstantKind.NIL:
                    cur[dst] = IRValueType.NIL
                elif ck == IRConstantKind.BOOL:
                    cur[dst] = IRValueType.BOOL
                elif ck == IRConstantKind.NUMBER:
                    cur[dst] = IRValueType.NUMBER
                elif ck == IRConstantKind.STRING:
                    cur[dst] = IRValueType.STRING
                else:
                    cur[dst] = IRValueType.DYNAMIC
            else:
                cur[dst] = IRValueType.DYNAMIC
            return

        if op == IROp.MOVE and dst is not None:
            (src,) = inst.args
            if inst.type_hint in ("NUM", "NUMBER"):
                cur[dst] = IRValueType.NUMBER
            elif inst.type_hint in ("STR", "STRING"):
                cur[dst] = IRValueType.STRING
            elif inst.type_hint in ("BOOL", "BOOLEAN"):
                cur[dst] = IRValueType.BOOL
            else:
                cur[dst] = cur.get(src, IRValueType.DYNAMIC)
            return

        if op == IROp.NEW_TABLE and dst is not None:
            cur[dst] = IRValueType.TABLE
            return

        if op == IROp.CLOSURE and dst is not None:
            cur[dst] = IRValueType.CLOSURE
            return

        if op == IROp.BINARY_OP and dst is not None:
            bcode, lhs, rhs = inst.args
            lt = cur.get(lhs, IRValueType.UNKNOWN)
            rt = cur.get(rhs, IRValueType.UNKNOWN)
            if bcode in ("EQ", "NE", "LT", "LE", "GT", "GE"):
                cur[dst] = IRValueType.BOOL
            elif bcode in ("ADD", "SUB", "MUL", "DIV", "IDIV", "MOD", "POW"):
                if lt == IRValueType.NUMBER and rt == IRValueType.NUMBER:
                    cur[dst] = IRValueType.NUMBER
                else:
                    cur[dst] = IRValueType.DYNAMIC
            elif bcode == "CONCAT":
                if lt in (IRValueType.STRING, IRValueType.NUMBER) and rt in (IRValueType.STRING, IRValueType.NUMBER):
                    cur[dst] = IRValueType.STRING
                else:
                    cur[dst] = IRValueType.DYNAMIC
            else:
                cur[dst] = IRValueType.DYNAMIC
            return

        if op == IROp.UNARY_OP and dst is not None:
            ucode, operand = inst.args
            ot = cur.get(operand, IRValueType.UNKNOWN)
            if ucode == "NOT":
                cur[dst] = IRValueType.BOOL
            elif ucode == "LEN":
                if ot in (IRValueType.STRING, IRValueType.TABLE):
                    cur[dst] = IRValueType.NUMBER
                else:
                    cur[dst] = IRValueType.DYNAMIC
            elif ucode == "NEG":
                cur[dst] = IRValueType.NUMBER if ot == IRValueType.NUMBER else IRValueType.DYNAMIC
            return

        if op == IROp.CALL and dst is not None:
            num_res = inst.args[3]
            if num_res <= 0:
                cur[dst] = IRValueType.DYNAMIC
            else:
                for off in range(num_res):
                    cur[dst + off] = IRValueType.DYNAMIC
            return

        if op == IROp.VARARG and dst is not None:
            num_res = inst.args[0]
            if num_res <= 0:
                cur[dst] = IRValueType.DYNAMIC
            else:
                for off in range(num_res):
                    cur[dst + off] = IRValueType.DYNAMIC
            return

        if op == IROp.PREP_ITER and dst is not None:
            cur[dst] = IRValueType.CLOSURE
            cur[dst + 1] = IRValueType.DYNAMIC
            cur[dst + 2] = IRValueType.DYNAMIC
            return

        if dst is not None:
            cur[dst] = IRValueType.DYNAMIC
