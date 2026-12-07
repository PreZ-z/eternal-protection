from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class StateLayoutStrategy(str, Enum):
    PACKED_BUFFER_LE = "PACKED_BUFFER_LE"
    CLOSURE_VAULT_CELLS = "CLOSURE_VAULT_CELLS"
    SPLIT_DUAL_RING = "SPLIT_DUAL_RING"
    HASHED_RECORD_SLOTS = "HASHED_RECORD_SLOTS"
    FLAT_REGISTER_TUPLE = "FLAT_REGISTER_TUPLE"
    HYBRID_MATRIX_CELLS = "HYBRID_MATRIX_CELLS"


class FingerprintAlgorithm(str, Enum):
    DUAL_LANE_MOD52 = "DUAL_LANE_MOD52"
    FNV1A_ROT_MIX = "FNV1A_ROT_MIX"
    SIP_ARX_ROUND = "SIP_ARX_ROUND"
    MURMUR_BMX32 = "MURMUR_BMX32"
    GALOIS_LFSR_CRC = "GALOIS_LFSR_CRC"
    FEISTEL_WORD_FOLD = "FEISTEL_WORD_FOLD"


class DigestEngineFamily(str, Enum):
    DUPLEX_ARX_SPONGE = "DUPLEX_ARX_SPONGE"
    CROSS_COUPLED_LCG_TRIPLE = "CROSS_COUPLED_LCG_TRIPLE"
    MERKLE_TREE_CASCADE = "MERKLE_TREE_CASCADE"
    MIYAGUCHI_PRENEEL_CHAIN = "MIYAGUCHI_PRENEEL_CHAIN"
    AFFINE_MATRIX_MOD_RING = "AFFINE_MATRIX_MOD_RING"


class LiteralEncodingStrategy(str, Enum):
    PACKED_XOR_SLICE_TABLE = "PACKED_XOR_SLICE_TABLE"
    DUAL_PART_SPLIT_DECODER = "DUAL_PART_SPLIT_DECODER"
    NIBBLE_PERMUTED_U32_POOL = "NIBBLE_PERMUTED_U32_POOL"


class CallGraphTopology(str, Enum):
    DAG_LAYERED_ORCHESTRATOR = "DAG_LAYERED_ORCHESTRATOR"
    DISPATCH_RING_PIPELINE = "DISPATCH_RING_PIPELINE"
    MUTUAL_CONTINUATION_CHAIN = "MUTUAL_CONTINUATION_CHAIN"
    TREE_REDUCE_HIERARCHY = "TREE_REDUCE_HIERARCHY"
    STATE_MACHINE_MONOLITH_WITH_HELPERS = "STATE_MACHINE_MONOLITH_WITH_HELPERS"


class ControlFlowStyle(str, Enum):
    REPEAT_UNTIL_STATE_DISPATCH = "REPEAT_UNTIL_STATE_DISPATCH"
    GUARDED_DO_BLOCKS_INTERLEAVED = "GUARDED_DO_BLOCKS_INTERLEAVED"
    TABLE_DRIVEN_STEP_EXECUTOR = "TABLE_DRIVEN_STEP_EXECUTOR"
    NESTED_BRANCH_CASCADE = "NESTED_BRANCH_CASCADE"


class FailureResponseMode(str, Enum):
    NONLINEAR_SPONGE_POISON = "NONLINEAR_SPONGE_POISON"
    COUPLED_LANE_AVALANCHE = "COUPLED_LANE_AVALANCHE"
    MATRIX_SHEAR_SCRAMBLE = "MATRIX_SHEAR_SCRAMBLE"
    KEY_RATCHET_DESYNC = "KEY_RATCHET_DESYNC"


class InterGroupCoupling(str, Enum):
    FORWARD_CASCADE = "FORWARD_CASCADE"
    TREE_PAIR_FOLD = "TREE_PAIR_FOLD"
    RING_ACCUMULATOR = "RING_ACCUMULATOR"
    INDEPENDENT_CONVERGE = "INDEPENDENT_CONVERGE"


class IdentifierGrammar(str, Enum):
    LEXICAL_SYLLABLE = "LEXICAL_SYLLABLE"
    COMPACT_REGISTER = "COMPACT_REGISTER"
    MIXED_HEX_STEM = "MIXED_HEX_STEM"
    GRAPH_ROLE_TOKEN = "GRAPH_ROLE_TOKEN"
    CAMEL_SHARD = "CAMEL_SHARD"


class ConstantExpressionMode(str, Enum):
    XOR_SPLIT = "XOR_SPLIT"
    AFFINE_FACTOR = "AFFINE_FACTOR"
    ROTATE_MASK = "ROTATE_MASK"
    MIXED_ARITH_BIT = "MIXED_ARITH_BIT"


class GuardianCombinatorMode(str, Enum):
    XOR_MUL_ROT = "XOR_MUL_ROT"
    ADD_FEISTEL_MIX = "ADD_FEISTEL_MIX"
    SPONGE_CASCADE = "SPONGE_CASCADE"
    AFFINE_ARX_RING = "AFFINE_ARX_RING"


class CheckFusionProfile(str, Enum):
    BALANCED_TRIAD = "BALANCED_TRIAD"
    HASH_CENTRIC = "HASH_CENTRIC"
    ALGEBRAIC_FOLD_CENTRIC = "ALGEBRAIC_FOLD_CENTRIC"
    INTERLEAVED_RATCHET_FUSION = "INTERLEAVED_RATCHET_FUSION"


class ProbeDomain(str, Enum):
    DBG_REFLECTION = "DBG_REFLECTION"
    BINARY_PACK_CODEC = "BINARY_PACK_CODEC"
    METATABLE_RAW_SEMANTICS = "METATABLE_RAW_SEMANTICS"
    IMMUTABLE_TABLE_FREEZE = "IMMUTABLE_TABLE_FREEZE"
    ERROR_PCALL_PROPAGATION = "ERROR_PCALL_PROPAGATION"
    ASSERT_MULTI_RETURN = "ASSERT_MULTI_RETURN"
    COROUTINE_STATE_MACHINE = "COROUTINE_STATE_MACHINE"
    NATIVE_VECTOR_BUFFER_IEEE = "NATIVE_VECTOR_BUFFER_IEEE"
    HOST_ENV_ANTI_HOOK = "HOST_ENV_ANTI_HOOK"
    IEEE754_NUMERIC_CALIBRATION = "IEEE754_NUMERIC_CALIBRATION"
    BIT32_ALGEBRAIC_IDENTITIES = "BIT32_ALGEBRAIC_IDENTITIES"
    CLOSURE_UPVALUE_ISOLATION = "CLOSURE_UPVALUE_ISOLATION"
    STRING_PATTERN_BYTE_COHERENCE = "STRING_PATTERN_BYTE_COHERENCE"
    TABLE_ITERATION_ARRAY_BOUNDARY = "TABLE_ITERATION_ARRAY_BOUNDARY"
    TASK_LIB_HOOK_CHECK = "TASK_LIB_HOOK_CHECK"
    GLOBAL_HOOK_IDENTITY_SWEEP = "GLOBAL_HOOK_IDENTITY_SWEEP"


CORE_PROBE_DOMAINS: tuple[ProbeDomain, ...] = (
    ProbeDomain.DBG_REFLECTION,
    ProbeDomain.BINARY_PACK_CODEC,
    ProbeDomain.METATABLE_RAW_SEMANTICS,
    ProbeDomain.IMMUTABLE_TABLE_FREEZE,
    ProbeDomain.ERROR_PCALL_PROPAGATION,
    ProbeDomain.ASSERT_MULTI_RETURN,
    ProbeDomain.COROUTINE_STATE_MACHINE,
    ProbeDomain.NATIVE_VECTOR_BUFFER_IEEE,
    ProbeDomain.HOST_ENV_ANTI_HOOK,
    ProbeDomain.BIT32_ALGEBRAIC_IDENTITIES,
)

OPTIONAL_PROBE_DOMAINS: tuple[ProbeDomain, ...] = (
    ProbeDomain.IEEE754_NUMERIC_CALIBRATION,
    ProbeDomain.CLOSURE_UPVALUE_ISOLATION,
    ProbeDomain.STRING_PATTERN_BYTE_COHERENCE,
    ProbeDomain.TABLE_ITERATION_ARRAY_BOUNDARY,
    ProbeDomain.TASK_LIB_HOOK_CHECK,
    ProbeDomain.GLOBAL_HOOK_IDENTITY_SWEEP,
)


@dataclass(frozen=True)
class ProbeSpec:
    domain: ProbeDomain
    variant: int
    group_index: int
    order_in_group: int
    step_tag: int
    witness_token: int
    challenge_params: tuple[int, ...]


@dataclass(frozen=True)
class AntiTamperArchitecturePlan:
    attempt_index: int
    state_layout: StateLayoutStrategy
    lane_count: int
    lane_permutation: tuple[int, ...]
    fingerprint_algo: FingerprintAlgorithm
    secondary_mixer_algo: FingerprintAlgorithm
    digest_engine: DigestEngineFamily
    literal_codec: LiteralEncodingStrategy
    call_topology: CallGraphTopology
    cf_style: ControlFlowStyle
    failure_mode: FailureResponseMode
    group_coupling: InterGroupCoupling
    identifier_grammar: IdentifierGrammar
    constant_mode: ConstantExpressionMode
    guardian_mode: GuardianCombinatorMode
    check_fusion_profile: CheckFusionProfile
    group_count: int
    probes: tuple[ProbeSpec, ...]
    initial_lanes: tuple[int, ...]
    group_seeds: tuple[int, ...]
    algo_params: tuple[int, ...]
    secondary_algo_params: tuple[int, ...]
    digest_params: tuple[int, ...]
    failure_params: tuple[int, ...]
    poison_mask_a: int
    poison_mask_b: int


@dataclass(frozen=True)
class ASTControlFlowMetrics:
    statement_counts: tuple[tuple[str, int], ...]
    while_count: int
    repeat_count: int
    numeric_for_count: int
    generic_for_count: int
    if_count: int
    do_count: int
    cyclomatic_complexity: int
    max_nesting_depth: int


@dataclass(frozen=True)
class ASTDataFlowMetrics:
    local_symbol_count: int
    mutated_local_count: int
    captured_local_count: int
    upvalue_binding_edges: int
    multi_return_flows: int
    index_access_count: int
    call_site_count: int
    estimated_def_use_depth: int
    state_passing_mode: str


@dataclass(frozen=True)
class FunctionDependencyMetrics:
    named_function_count: int
    anonymous_closure_count: int
    internal_call_edges: int
    degree_sequence: tuple[tuple[int, int], ...]
    dag_depth: int


@dataclass(frozen=True)
class AntiTamperArchitectureFingerprint:
    fingerprint_sha256: str
    state_layout: StateLayoutStrategy
    lane_count: int
    state_passing_mode: str
    fingerprint_algo: FingerprintAlgorithm
    secondary_mixer_algo: FingerprintAlgorithm
    digest_engine: DigestEngineFamily
    literal_codec: LiteralEncodingStrategy
    failure_mode: FailureResponseMode
    guardian_mode: GuardianCombinatorMode
    check_fusion_profile: CheckFusionProfile
    call_topology: CallGraphTopology
    cf_style: ControlFlowStyle
    group_coupling: InterGroupCoupling
    group_count: int
    group_partition_sizes: tuple[int, ...]
    active_domain_variants: tuple[tuple[str, int], ...]
    optional_domains: tuple[str, ...]
    ordered_probe_schedule: tuple[tuple[int, str, int], ...]
    check_fusion_counts: tuple[int, int, int, int]
    witness_binding_channels: tuple[str, ...]
    control_flow: ASTControlFlowMetrics
    data_flow: ASTDataFlowMetrics
    call_graph: FunctionDependencyMetrics


@dataclass(frozen=True)
class SimilarityBreakdown:
    total_similarity: float
    algorithm_similarity: float
    state_similarity: float
    call_graph_similarity: float
    control_flow_similarity: float
    data_flow_similarity: float
    component_similarity: float
    probe_schedule_similarity: float
    check_fusion_similarity: float
    exact_core_tuple_collision: bool


@dataclass(frozen=True)
class DiversityValidationResult:
    accepted: bool
    attempt_index: int
    rejected_attempts: int
    max_prior_similarity: float
    threshold: float
    ast_syntax_valid: bool
    semantic_valid: bool
    zero_unused_functions: bool
    nearest_breakdown: SimilarityBreakdown | None = None
    rejection_reasons: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class AntiTamperBuildReport:
    plan: AntiTamperArchitecturePlan
    fingerprint: AntiTamperArchitectureFingerprint
    validation: DiversityValidationResult
    expected_witness_u32: int
    raw_antitamper_luau: str
    guard_var_name: str
    delta_var_name: str
