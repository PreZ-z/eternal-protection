from __future__ import annotations

import hashlib

from wraithbyte.diversification import WraithDRBG
from wraithbyte.security.antitamper_gen.algorithms import (
    derive_digest_params,
    derive_failure_params,
    derive_fingerprint_params,
    emit_fingerprint_function_luau,
)
from wraithbyte.security.antitamper_gen.fingerprint import (
    AntiTamperDiversityRegistry,
    ArchitectureFingerprintExtractor,
    GLOBAL_DIVERSITY_REGISTRY,
)
from wraithbyte.security.antitamper_gen.models import (
    AntiTamperArchitectureFingerprint,
    AntiTamperArchitecturePlan,
    AntiTamperBuildReport,
    CORE_PROBE_DOMAINS,
    CallGraphTopology,
    CheckFusionProfile,
    ConstantExpressionMode,
    ControlFlowStyle,
    DigestEngineFamily,
    FailureResponseMode,
    FingerprintAlgorithm,
    GuardianCombinatorMode,
    IdentifierGrammar,
    InterGroupCoupling,
    LiteralEncodingStrategy,
    OPTIONAL_PROBE_DOMAINS,
    ProbeDomain,
    ProbeSpec,
    StateLayoutStrategy,
)
from wraithbyte.security.antitamper_gen.naming_constants import (
    PolymorphicConstantSynthesizer,
    PolymorphicIdentifierSynthesizer,
    PolymorphicLiteralVault,
)
from wraithbyte.security.antitamper_gen.probes import (
    PolymorphicProbeSynthesizer,
    derive_probe_challenge_params,
)
from wraithbyte.security.antitamper_gen.state_emitter import PolymorphicStateEngineEmitter
from wraithbyte.security.antitamper_gen.topologies import PolymorphicTopologyAssembler


class DiversityRejectionError(RuntimeError):
    pass


def _estimate_discrete_overlap(
    plan: AntiTamperArchitecturePlan,
    prior: AntiTamperArchitectureFingerprint,
) -> tuple[bool, float]:
    exact_core = (
        plan.state_layout == prior.state_layout
        and plan.digest_engine == prior.digest_engine
        and plan.call_topology == prior.call_topology
        and plan.fingerprint_algo == prior.fingerprint_algo
    )
    algo_m = (
        (1.0 if plan.fingerprint_algo == prior.fingerprint_algo else 0.0)
        + (1.0 if plan.secondary_mixer_algo == prior.secondary_mixer_algo else 0.0)
        + (1.0 if plan.digest_engine == prior.digest_engine else 0.0)
        + (1.0 if plan.literal_codec == prior.literal_codec else 0.0)
        + (1.0 if plan.failure_mode == prior.failure_mode else 0.0)
        + (1.0 if plan.guardian_mode == prior.guardian_mode else 0.0)
    ) / 6.0
    state_m = 0.80 * (1.0 if plan.state_layout == prior.state_layout else 0.0) + 0.20 * (
        1.0 if plan.lane_count == prior.lane_count else 0.3
    )
    topo_m = 1.0 if plan.call_topology == prior.call_topology else 0.25
    cf_m = 1.0 if plan.cf_style == prior.cf_style else 0.25
    fus_m = 1.0 if plan.check_fusion_profile == prior.check_fusion_profile else 0.25
    est = 0.24 * algo_m + 0.28 * state_m + 0.20 * topo_m + 0.16 * cf_m + 0.12 * fus_m
    return exact_core, est


class PolymorphicAntiTamperGenerator:
    MAX_REGENERATION_ATTEMPTS = 256

    @classmethod
    def synthesize_plan(
        cls,
        master_seed: bytes,
        attempt_index: int = 0,
    ) -> AntiTamperArchitecturePlan:
        drbg = WraithDRBG(
            master_seed or b"WRAITH_POLY_AT_DEFAULT_SEED",
            f"WRAITH_POLY_ANTITAMPER_V4_ATTEMPT_{attempt_index}",
        )

        layouts = tuple(StateLayoutStrategy)
        fp_algos = tuple(FingerprintAlgorithm)
        digests = tuple(DigestEngineFamily)
        lit_codecs = tuple(LiteralEncodingStrategy)
        topologies = tuple(CallGraphTopology)
        cf_styles = tuple(ControlFlowStyle)
        fail_modes = tuple(FailureResponseMode)
        couplings = tuple(InterGroupCoupling)
        id_grammars = tuple(IdentifierGrammar)
        const_modes = tuple(ConstantExpressionMode)
        guard_modes = tuple(GuardianCombinatorMode)
        fusion_profs = tuple(CheckFusionProfile)

        state_layout = layouts[drbg.rand_range(0, len(layouts))]
        fp_idx = drbg.rand_range(0, len(fp_algos))
        fp_algo = fp_algos[fp_idx]
        mix2_offset = 1 + drbg.rand_range(0, len(fp_algos) - 1)
        mix2_algo = fp_algos[(fp_idx + mix2_offset) % len(fp_algos)]

        digest_engine = digests[drbg.rand_range(0, len(digests))]
        literal_codec = lit_codecs[drbg.rand_range(0, len(lit_codecs))]
        call_topology = topologies[drbg.rand_range(0, len(topologies))]
        cf_style = cf_styles[drbg.rand_range(0, len(cf_styles))]
        failure_mode = fail_modes[drbg.rand_range(0, len(fail_modes))]
        group_coupling = couplings[drbg.rand_range(0, len(couplings))]
        id_grammar = id_grammars[drbg.rand_range(0, len(id_grammars))]
        const_mode = const_modes[drbg.rand_range(0, len(const_modes))]
        g_drbg = WraithDRBG(master_seed or b"WRAITH_DEFAULT_GUARDIAN_SEED", "WRAITH_BYTECODE_GUARDIANS_V4")
        guardian_mode = guard_modes[g_drbg.rand_range(0, len(guard_modes))]
        fusion_prof = fusion_profs[drbg.rand_range(0, len(fusion_profs))]

        lane_count = drbg.rand_range(4, 8)
        group_count = drbg.rand_range(3, 7)

        opt_pool = drbg.shuffle(list(OPTIONAL_PROBE_DOMAINS))
        opt_count = drbg.rand_range(2, len(OPTIONAL_PROBE_DOMAINS) + 1)
        chosen_domains: list[ProbeDomain] = drbg.shuffle(list(CORE_PROBE_DOMAINS) + opt_pool[:opt_count])

        group_buckets: list[list[ProbeDomain]] = [[] for _ in range(group_count)]
        for idx, dom in enumerate(chosen_domains):
            if idx < group_count * 2:
                target_g = idx % group_count
            else:
                target_g = drbg.rand_range(0, group_count)
            group_buckets[target_g].append(dom)

        probe_specs: list[ProbeSpec] = []
        used_tags: set[int] = set()
        for g_idx0, g_doms in enumerate(group_buckets):
            g_doms = drbg.shuffle(g_doms)
            for ord_i, dom in enumerate(g_doms):
                variant = drbg.rand_range(0, 2)
                step_tag = drbg.rand_range(101, 29999)
                while step_tag in used_tags:
                    step_tag += 19
                used_tags.add(step_tag)
                w_tok = drbg.rand_range(0x1001, 0x7FFFFF) | 1
                ch_params = derive_probe_challenge_params(drbg, dom, variant)
                probe_specs.append(
                    ProbeSpec(
                        domain=dom,
                        variant=variant,
                        group_index=g_idx0 + 1,
                        order_in_group=ord_i,
                        step_tag=step_tag,
                        witness_token=w_tok,
                        challenge_params=ch_params,
                    )
                )

        total_words = lane_count + group_count + 2
        perm = drbg.shuffle(list(range(total_words)))

        initial_lanes = tuple(drbg.rand_range(0x10101, 0x7FFFFFFF) | 1 for _ in range(lane_count))
        group_seeds = tuple(drbg.rand_range(0x10101, 0x7FFFFFFF) | 1 for _ in range(group_count))
        algo_params = derive_fingerprint_params(drbg, fp_algo)
        secondary_params = derive_fingerprint_params(drbg, mix2_algo)
        digest_params = derive_digest_params(drbg, digest_engine)
        failure_params = derive_failure_params(drbg, failure_mode)
        pm_a = drbg.rand_range(0x11, 0xEF) | 1
        pm_b = drbg.rand_range(0x11, 0xEF) | 1
        if pm_b == pm_a:
            pm_b = ((pm_b + 2) & 0xFF) | 1

        return AntiTamperArchitecturePlan(
            attempt_index=attempt_index,
            state_layout=state_layout,
            lane_count=lane_count,
            lane_permutation=tuple(perm),
            fingerprint_algo=fp_algo,
            secondary_mixer_algo=mix2_algo,
            digest_engine=digest_engine,
            literal_codec=literal_codec,
            call_topology=call_topology,
            cf_style=cf_style,
            failure_mode=failure_mode,
            group_coupling=group_coupling,
            identifier_grammar=id_grammar,
            constant_mode=const_mode,
            guardian_mode=guardian_mode,
            check_fusion_profile=fusion_prof,
            group_count=group_count,
            probes=tuple(probe_specs),
            initial_lanes=initial_lanes,
            group_seeds=group_seeds,
            algo_params=algo_params,
            secondary_algo_params=secondary_params,
            digest_params=digest_params,
            failure_params=failure_params,
            poison_mask_a=pm_a,
            poison_mask_b=pm_b,
        )

    @classmethod
    def emit_from_plan(
        cls,
        plan: AntiTamperArchitecturePlan,
        master_seed: bytes,
        embed_delta: bool = True,
    ) -> tuple[str, str, str, int, tuple[int, int, int, int]]:
        drbg = WraithDRBG(
            master_seed or b"WRAITH_POLY_AT_DEFAULT_SEED",
            f"WRAITH_POLY_EMIT_V4_{plan.attempt_index}",
        )
        ident = PolymorphicIdentifierSynthesizer(drbg, plan.identifier_grammar)
        const = PolymorphicConstantSynthesizer(drbg, plan.constant_mode)
        vault = PolymorphicLiteralVault(drbg, plan.literal_codec, ident, const)
        engine = PolymorphicStateEngineEmitter(plan, drbg, ident, const)
        probe_synth = PolymorphicProbeSynthesizer(
            drbg, ident, const, vault, engine, fusion_profile=plan.check_fusion_profile
        )
        topo_asm = PolymorphicTopologyAssembler(plan, drbg, ident, const, engine, probe_synth)

        fn_entry = ident.fresh("atrun")
        topo_luau = topo_asm.emit_verification_topology(fn_entry)

        fp_luau = emit_fingerprint_function_luau(
            engine.bindings.fn_fp,
            plan.fingerprint_algo,
            plan.algo_params,
            ident,
            const,
        )
        mix2_luau = emit_fingerprint_function_luau(
            engine.bindings.fn_mix2,
            plan.secondary_mixer_algo,
            plan.secondary_algo_params,
            ident,
            const,
        )
        machinery_luau = engine.emit_state_machinery_luau(fp_luau, mix2_luau)
        vault_luau = vault.emit_runtime_decoder()

        expected_witness = engine.sim.squeeze_witness()
        v_guard = ident.fresh("wgd")
        v_delta = ident.fresh("wdl") if embed_delta else ""

        if embed_delta:
            full_luau = (
                f"{vault_luau}\n"
                f"{machinery_luau}\n"
                f"{topo_luau}\n"
                f"local {v_guard} = {fn_entry}()\n"
                f"local {v_delta} = _wb_bxor({v_guard}, {const.emit_u32(expected_witness)})"
            )
        else:
            full_luau = (
                f"{vault_luau}\n"
                f"{machinery_luau}\n"
                f"{topo_luau}\n"
                f"local {v_guard} = {fn_entry}()"
            )

        fusion_counts = (
            engine.sim.verify_eq_count,
            engine.sim.verify_hash_count,
            engine.sim.fold_obs_count,
            engine.sim.group_ckpt_count,
        )
        return full_luau, v_guard, v_delta, expected_witness, fusion_counts

    @classmethod
    def generate_verified(
        cls,
        master_seed: bytes,
        deterministic: bool = True,
        registry: AntiTamperDiversityRegistry | None = None,
        strict_reject: bool = True,
        max_attempts: int | None = None,
        embed_delta: bool = True,
    ) -> AntiTamperBuildReport:
        active_registry = registry if registry is not None else GLOBAL_DIVERSITY_REGISTRY
        seed_key = hashlib.sha256(master_seed or b"WRAITH_DEFAULT").digest()
        limit = max_attempts if max_attempts is not None else cls.MAX_REGENERATION_ATTEMPTS

        cached_attempt = active_registry.cached_attempt_for_seed(seed_key, deterministic=deterministic)
        if cached_attempt is not None:
            plan = cls.synthesize_plan(master_seed, attempt_index=cached_attempt)
            luau_code, v_guard, v_delta, exp_w, fusion_counts = cls.emit_from_plan(
                plan, master_seed, embed_delta=embed_delta
            )
            fp, syn_ok, sem_ok, unused_ok, reasons = ArchitectureFingerprintExtractor.analyze_and_extract(
                luau_code, plan, fusion_counts, v_guard, v_delta
            )
            val = active_registry.evaluate_candidate(
                fp,
                syn_ok,
                sem_ok,
                unused_ok,
                reasons,
                attempt_index=cached_attempt,
                rejected_so_far=cached_attempt,
                seed_key=seed_key,
                deterministic=True,
            )
            return AntiTamperBuildReport(
                plan=plan,
                fingerprint=fp,
                validation=val,
                expected_witness_u32=exp_w,
                raw_antitamper_luau=luau_code,
                guard_var_name=v_guard,
                delta_var_name=v_delta,
            )

        rejected = 0
        best_report: AntiTamperBuildReport | None = None
        prior_fps = active_registry.fingerprints[-active_registry.window_size :]

        candidate_plans: list[tuple[float, int, AntiTamperArchitecturePlan]] = []
        for attempt in range(limit):
            plan = cls.synthesize_plan(master_seed, attempt_index=attempt)
            worst_est = 0.0
            has_core_collision = False
            for pfp in prior_fps:
                core_col, est = _estimate_discrete_overlap(plan, pfp)
                if core_col:
                    has_core_collision = True
                if est > worst_est:
                    worst_est = est
            if not has_core_collision and worst_est <= active_registry.max_similarity * 0.85:
                luau_code, v_guard, v_delta, exp_w, fusion_counts = cls.emit_from_plan(
                    plan, master_seed, embed_delta=embed_delta
                )
                fp, syn_ok, sem_ok, unused_ok, reasons = ArchitectureFingerprintExtractor.analyze_and_extract(
                    luau_code, plan, fusion_counts, v_guard, v_delta
                )
                val = active_registry.evaluate_candidate(
                    fp,
                    syn_ok,
                    sem_ok,
                    unused_ok,
                    reasons,
                    attempt_index=attempt,
                    rejected_so_far=rejected,
                    seed_key=seed_key,
                    deterministic=deterministic,
                )
                report = AntiTamperBuildReport(
                    plan=plan,
                    fingerprint=fp,
                    validation=val,
                    expected_witness_u32=exp_w,
                    raw_antitamper_luau=luau_code,
                    guard_var_name=v_guard,
                    delta_var_name=v_delta,
                )
                if val.accepted:
                    active_registry.record(
                        fp,
                        seed_key=seed_key,
                        attempt_index=attempt,
                        deterministic=deterministic,
                    )
                    return report
                rejected += 1
                if syn_ok and sem_ok and unused_ok:
                    if best_report is None or val.max_prior_similarity < best_report.validation.max_prior_similarity:
                        best_report = report
            else:
                penalty = (1.0 if has_core_collision else 0.0) + worst_est
                candidate_plans.append((penalty, attempt, plan))
                rejected += 1

        candidate_plans.sort(key=lambda x: x[0])
        for _, attempt, plan in candidate_plans[:6]:
            luau_code, v_guard, v_delta, exp_w, fusion_counts = cls.emit_from_plan(
                plan, master_seed, embed_delta=embed_delta
            )
            fp, syn_ok, sem_ok, unused_ok, reasons = ArchitectureFingerprintExtractor.analyze_and_extract(
                luau_code, plan, fusion_counts, v_guard, v_delta
            )
            val = active_registry.evaluate_candidate(
                fp,
                syn_ok,
                sem_ok,
                unused_ok,
                reasons,
                attempt_index=attempt,
                rejected_so_far=rejected,
                seed_key=seed_key,
                deterministic=deterministic,
            )
            report = AntiTamperBuildReport(
                plan=plan,
                fingerprint=fp,
                validation=val,
                expected_witness_u32=exp_w,
                raw_antitamper_luau=luau_code,
                guard_var_name=v_guard,
                delta_var_name=v_delta,
            )
            if val.accepted:
                active_registry.record(
                    fp,
                    seed_key=seed_key,
                    attempt_index=attempt,
                    deterministic=deterministic,
                )
                return report
            if syn_ok and sem_ok and unused_ok:
                if best_report is None or val.max_prior_similarity < best_report.validation.max_prior_similarity:
                    best_report = report

        if strict_reject or best_report is None:
            last_reasons = best_report.validation.rejection_reasons if best_report else ("all_attempts_invalid",)
            raise DiversityRejectionError(
                f"Anti-Tamper diversity validation rejected all {limit} attempts: {last_reasons}"
            )

        active_registry.record(
            best_report.fingerprint,
            seed_key=seed_key,
            attempt_index=best_report.plan.attempt_index,
            deterministic=deterministic,
        )
        return best_report
