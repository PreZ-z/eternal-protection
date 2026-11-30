from dataclasses import dataclass
from enum import Enum

from wraithbyte.compiler.analysis import FunctionClassifier, FunctionMetrics
from wraithbyte.compiler.ir import IRModule
from wraithbyte.diversification import WraithDRBG


class VMTarget(str, Enum):
    VM_A = "VM_A"
    VM_B = "VM_B"


class AssignmentPolicy(str, Enum):
    HEURISTIC_DUAL = "heuristic_dual"
    ALTERNATING_DUAL = "alternating_dual"
    SEEDED_RANDOM = "seeded_random"
    VM_A_ONLY = "vm_a_only"
    VM_B_ONLY = "vm_b_only"
    EXPLICIT = "explicit"


@dataclass(frozen=True)
class FunctionAssignmentDecision:
    func_id: int
    debug_name: str
    target_vm: VMTarget
    policy_used: str
    rationale: str


@dataclass(frozen=True)
class ModuleAssignmentPlan:
    decisions: dict[int, FunctionAssignmentDecision]

    def target_for(self, func_id: int) -> VMTarget:
        return self.decisions[func_id].target_vm

    def vm_a_func_ids(self) -> list[int]:
        return [fid for fid, d in sorted(self.decisions.items()) if d.target_vm == VMTarget.VM_A]

    def vm_b_func_ids(self) -> list[int]:
        return [fid for fid, d in sorted(self.decisions.items()) if d.target_vm == VMTarget.VM_B]


class VMAssignmentEngine:
    def __init__(
        self,
        policy: AssignmentPolicy = AssignmentPolicy.HEURISTIC_DUAL,
        explicit_overrides: dict[str | int, VMTarget | str] | None = None,
        master_seed: bytes = b"\x51\xe8\x29\x4c\xa0\x73\xb1\x9d\x64\x02\xf7\x8a\x11\xd5\x3e\xc9",
    ) -> None:
        self.policy = policy
        self.explicit_overrides = explicit_overrides or {}
        self.master_seed = master_seed

    def assign(self, module: IRModule) -> ModuleAssignmentPlan:
        classifier = FunctionClassifier()
        metrics_map = classifier.classify_module(module)
        drbg = WraithDRBG(self.master_seed, "VM_ASSIGNMENT_V1")

        decisions: dict[int, FunctionAssignmentDecision] = {}
        for proto in module.functions:
            fid = proto.func_id
            m = metrics_map[fid]
            target, rationale = self._decide_for_function(fid, proto.debug_name, m, drbg)
            decisions[fid] = FunctionAssignmentDecision(
                func_id=fid,
                debug_name=proto.debug_name,
                target_vm=target,
                policy_used=self.policy.value,
                rationale=rationale,
            )

        if self.policy in (AssignmentPolicy.HEURISTIC_DUAL, AssignmentPolicy.ALTERNATING_DUAL) and len(module.functions) >= 2:
            targets_present = {d.target_vm for d in decisions.values()}
            if len(targets_present) == 1:
                last_fid = module.functions[-1].func_id
                old_d = decisions[last_fid]
                flipped = VMTarget.VM_B if old_d.target_vm == VMTarget.VM_A else VMTarget.VM_A
                decisions[last_fid] = FunctionAssignmentDecision(
                    func_id=last_fid,
                    debug_name=old_d.debug_name,
                    target_vm=flipped,
                    policy_used=self.policy.value,
                    rationale="Balanced dual-VM enforcement across multi-function module",
                )

        return ModuleAssignmentPlan(decisions=decisions)

    def _decide_for_function(
        self,
        func_id: int,
        debug_name: str,
        metrics: FunctionMetrics,
        drbg: WraithDRBG,
    ) -> tuple[VMTarget, str]:
        if func_id in self.explicit_overrides:
            raw = self.explicit_overrides[func_id]
            return VMTarget(raw), f"Explicit override by func_id={func_id}"
        if debug_name in self.explicit_overrides:
            raw = self.explicit_overrides[debug_name]
            return VMTarget(raw), f"Explicit override by debug_name='{debug_name}'"

        if self.policy == AssignmentPolicy.VM_A_ONLY:
            return VMTarget.VM_A, "Forced VM-A (register VM) by policy vm_a_only"

        if self.policy == AssignmentPolicy.VM_B_ONLY:
            return VMTarget.VM_B, "Forced VM-B (stack VM) by policy vm_b_only"

        if self.policy == AssignmentPolicy.ALTERNATING_DUAL:
            t = VMTarget.VM_A if (func_id % 2 == 0) else VMTarget.VM_B
            return t, f"Alternating assignment by func_id parity ({func_id} % 2)"

        if self.policy == AssignmentPolicy.SEEDED_RANDOM:
            bit = drbg.rand_u32() & 1
            t = VMTarget.VM_A if bit == 0 else VMTarget.VM_B
            return t, "Seeded HMAC-DRBG assignment"

        pref = VMTarget(metrics.preferred_architecture)
        return (
            pref,
            f"Heuristic classification (arith+tbl={metrics.arithmetic_ops + metrics.table_ops}, "
            f"calls+upvals={metrics.call_ops + metrics.upvalue_ops})",
        )
