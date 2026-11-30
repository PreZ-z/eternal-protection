from wraithbyte.compiler.ast import (
    Block,
    Expr,
    NumberLiteral,
    Program,
)
from wraithbyte.compiler.transforms.ast_rewriter import (
    bin_op,
    bit32_call,
    map_expr_children,
    map_stmt_children,
    num_lit,
)
from wraithbyte.diversification import WraithDRBG


def mod_inverse_pow2(a: int, bits: int = 32) -> int:
    mask = (1 << bits) - 1
    x = 1
    for _ in range(5):
        x = (x * (2 - a * x)) & mask
    return x


class PolymorphicMBARewriter:
    def __init__(
        self,
        seed: bytes,
        depth: int = 2,
        skip_trivial: bool = True,
        style_mix: bool = True,
    ) -> None:
        self.drbg = WraithDRBG(seed, "POLYMORPHIC_MBA_REWRITER_V1")
        self.depth = max(1, min(depth, 4))
        self.skip_trivial = skip_trivial
        self.style_mix = style_mix

    def transform_program(self, program: Program) -> Program:
        new_body = self._transform_block(program.body)
        return Program(
            span=program.span,
            body=new_body,
            source_name=program.source_name,
            source_sha256=program.source_sha256,
        )

    def _transform_block(self, block: Block) -> Block:
        new_stmts = [
            map_stmt_children(s, self._transform_expr, self._transform_block)
            for s in block.statements
        ]
        return Block(span=block.span, statements=tuple(new_stmts))

    def _transform_expr(self, expr: Expr) -> Expr:
        mapped = map_expr_children(expr, self._transform_expr, self._transform_block)
        if isinstance(mapped, NumberLiteral):
            return self._rewrite_number_literal(mapped)
        return mapped

    def _rewrite_number_literal(self, node: NumberLiteral) -> Expr:
        val = node.value
        if not val.is_integer():
            return node
        ival = int(val)
        if self.skip_trivial and ival in (0, 1, -1):
            return node
        if ival < 0 or ival > 0x7FFFFFFF:
            return node
        return self._synthesize_mba_expr(ival, self.depth)

    def _synthesize_mba_expr(self, n: int, depth: int) -> Expr:
        if depth <= 0 or n < 0 or n > 0x7FFFFFFF:
            return num_lit(n, self.drbg, self.style_mix)

        strategy = self.drbg.rand_range(0, 5)

        if strategy == 0:
            x = self.drbg.rand_range(3, 4095)
            y = n ^ x
            xor_part = bit32_call("bxor", self._synthesize_mba_expr(x, depth - 1), num_lit(y, self.drbg, self.style_mix))
            and_part = bit32_call("band", num_lit(x, self.drbg, self.style_mix), num_lit(y, self.drbg, self.style_mix))
            sum_xy = bin_op("+", xor_part, bin_op("*", num_lit(2, self.drbg, self.style_mix), and_part))
            diff = (x + y) - n
            if diff >= 0:
                return bin_op("-", sum_xy, num_lit(diff, self.drbg, self.style_mix))
            return bin_op("+", sum_xy, num_lit(-diff, self.drbg, self.style_mix))

        if strategy == 1:
            mask = self.drbg.rand_range(17, 65535)
            p1 = n & mask
            p2 = n & (~mask & 0x7FFFFFFF)
            or_expr = bit32_call(
                "bor",
                self._synthesize_mba_expr(p1, depth - 1),
                num_lit(p2, self.drbg, self.style_mix),
            )
            return or_expr

        if strategy == 2 and n <= 0xFFFF:
            odd_a = (self.drbg.rand_range(3, 63) * 2) + 1
            b = self.drbg.rand_range(11, 511)
            encoded = odd_a * n + b
            sub_expr = bin_op("-", self._synthesize_mba_expr(encoded, depth - 1), num_lit(b, self.drbg, self.style_mix))
            return bin_op("//", sub_expr, num_lit(odd_a, self.drbg, self.style_mix))

        if strategy == 3:
            k1 = self.drbg.rand_range(19, 32767)
            k2 = self.drbg.rand_range(23, 32767)
            encoded = n ^ k1 ^ k2
            inner = bit32_call("bxor", self._synthesize_mba_expr(encoded, depth - 1), num_lit(k2, self.drbg, self.style_mix))
            return bit32_call("bxor", inner, num_lit(k1, self.drbg, self.style_mix))

        a = self.drbg.rand_range(5, max(6, min(4096, n // 2 + 7)))
        b = n - a
        if b >= 0:
            return bin_op(
                "+",
                self._synthesize_mba_expr(a, depth - 1),
                self._synthesize_mba_expr(b, depth - 1),
            )
        return bin_op(
            "-",
            self._synthesize_mba_expr(a, depth - 1),
            num_lit(-b, self.drbg, self.style_mix),
        )
