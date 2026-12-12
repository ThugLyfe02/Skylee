"""Compiled allowlist for whole-result V5 replay inside Intelligence Studio."""
from __future__ import annotations

from importlib import import_module
from typing import Literal
from uuid import UUID

from .documents import Request

Family = Literal["geometry","transition","belief","interrogation","abstraction","trajectory","tournament","artifact","structural","mechanism","tensor","immune","market","jurisdiction","goal",
                 "dialect","survival","spectral","conjecture","automata","prior_art","chaos","hardware","structuring",
                 "governor","voice","spatial","consolidation","adaptive","royalty","shield","compute","axiom_world","axiom_glue","axiom_fork","axiom_match","axiom_premises","axiom_negotiate","axiom_meta","axiom_protocol","axiom_defense","axiom_factory","axiom_audio","axiom_claims","axiom_benchmark","axiom_qualify","axiom_regression","axiom_budget","axiom_invalidate","axiom_specialist","axiom_attribution","axiom_circuit","axiom_depreciate","axiom_capital","axiom_ground_truth","axiom_counterfactual","axiom_mutation","axiom_contamination","axiom_science","axiom_aletheia","axiom_nemesis","axiom_chronos","axiom_daedalus","axiom_metis","axiom_palimpsest","axiom_oracle","axiom_prometheus","axiom_atlas","axiom_aegis","axiom_singularity","axiom_veritas","axiom_ouroboros","axiom_hyperion","axiom_archimedes","axiom_pantheon","axiom_obsidian","axiom_eternity","axiom_omega","axiom_mnemosyne","axiom_helios","axiom_morpheus","axiom_cassandra","axiom_genesis","axiom_antibody","axiom_argus"]


class Computation(Request):
    record_id: UUID
    family: Family


ADAPTERS = {
    "axiom_omega":("axiom", "memory", {"axiom.omega"}),
    "axiom_mnemosyne":("axiom", "memory", {"axiom.mnemosyne"}),
    "axiom_helios":("axiom", "memory", {"axiom.helios"}),
    "axiom_morpheus":("axiom", "memory", {"axiom.morpheus"}),
    "axiom_cassandra":("axiom", "memory", {"axiom.cassandra"}),
    "axiom_genesis":("axiom", "memory", {"axiom.genesis"}),
    "axiom_antibody":("axiom", "memory", {"axiom.antibody"}),
    "axiom_argus":("axiom", "memory", {"axiom.argus"}),

    "axiom_singularity":("axiom", "memory", {"axiom.singularity"}),
    "axiom_veritas":("axiom", "memory", {"axiom.veritas"}),
    "axiom_ouroboros":("axiom", "memory", {"axiom.ouroboros"}),
    "axiom_hyperion":("axiom", "memory", {"axiom.hyperion"}),
    "axiom_archimedes":("axiom", "memory", {"axiom.archimedes"}),
    "axiom_pantheon":("axiom", "memory", {"axiom.pantheon"}),
    "axiom_obsidian":("axiom", "memory", {"axiom.obsidian"}),
    "axiom_eternity":("axiom", "memory", {"axiom.eternity"}),

    "axiom_aletheia":("axiom", "memory", {"axiom.aletheia"}),
    "axiom_nemesis":("axiom", "memory", {"axiom.nemesis"}),
    "axiom_chronos":("axiom", "memory", {"axiom.chronos"}),
    "axiom_daedalus":("axiom", "memory", {"axiom.daedalus"}),
    "axiom_metis":("axiom", "memory", {"axiom.metis"}),
    "axiom_palimpsest":("axiom", "memory", {"axiom.palimpsest"}),
    "axiom_oracle":("axiom", "memory", {"axiom.oracle"}),
    "axiom_prometheus":("axiom", "memory", {"axiom.prometheus"}),
    "axiom_atlas":("axiom", "memory", {"axiom.atlas"}),
    "axiom_aegis":("axiom", "memory", {"axiom.aegis"}),

    "axiom_circuit":("axiom", "memory", {"axiom.circuit"}),
    "axiom_depreciate":("axiom", "memory", {"axiom.depreciate"}),
    "axiom_capital":("axiom", "memory", {"axiom.capital"}),
    "axiom_ground_truth":("axiom", "memory", {"axiom.ground_truth"}),
    "axiom_counterfactual":("axiom", "memory", {"axiom.counterfactual"}),
    "axiom_mutation":("axiom", "memory", {"axiom.mutation"}),
    "axiom_contamination":("axiom", "memory", {"axiom.contamination"}),
    "axiom_science":("axiom", "memory", {"axiom.science"}),

    "axiom_claims":("axiom", "memory", {"axiom.claims"}),
    "axiom_benchmark":("axiom", "memory", {"axiom.benchmark"}),
    "axiom_qualify":("axiom", "memory", {"axiom.qualify"}),
    "axiom_regression":("axiom", "memory", {"axiom.regression"}),
    "axiom_budget":("axiom", "memory", {"axiom.budget"}),
    "axiom_invalidate":("axiom", "memory", {"axiom.invalidate"}),
    "axiom_specialist":("axiom", "memory", {"axiom.specialist"}),
    "axiom_attribution":("axiom", "memory", {"axiom.attribution"}),

    "axiom_audio":("axiom", "memory", {"axiom.audio"}),
    "axiom_protocol":("axiom", "simulation", {"axiom.protocol"}),
    "axiom_defense":("axiom", "simulation", {"axiom.defense"}),
    "axiom_factory":("axiom", "artifact_execution", {"axiom.factory"}),
    "axiom_premises":("axiom", "memory", {"axiom.premises"}),
    "axiom_negotiate":("axiom", "simulation", {"axiom.negotiate"}),
    "axiom_meta":("axiom", "training", {"axiom.meta"}),
    "axiom_world":("axiom", "simulation", {"axiom.world"}),
    "axiom_glue":("axiom", "memory", {"axiom.glue"}),
    "axiom_fork":("axiom", "simulation", {"axiom.fork"}),
    "axiom_match":("axiom", "memory", {"axiom.match"}),
    "geometry":("geometry", "memory", {"geometry.embedding","geometry.curvature","geometry.comparison","geometry.distance"}),
    "transition":("transition_systems", "simulation", {"transition.check","transition.differential"}),
    "belief":("belief_design", "simulation", {"belief.posterior","belief.plan","belief.design"}),
    "interrogation":("interrogation", "simulation", {"interrogation.ranking","interrogation.posterior"}),
    "abstraction":("abstractions", "memory", {"abstraction.archive"}),
    "trajectory":("trajectories", "memory", {"trajectory.prediction"}),
    "tournament":("tournament", "simulation", {"tournament.result"}),
    "artifact":("artifact_apps", "artifact_execution", {"artifact.result","artifact.export"}),
    "structural":("structural", None, {"structural.match"}),
    "mechanism":("mechanism_design", "simulation", {"mechanism.vcg","mechanism.incentives","mechanism.escrow"}),
    "tensor":("tensor_memory", "memory", {"tensor.mps","tensor.query"}),
    "immune":("immune", "memory", {"immune.fit","immune.profile","immune.detection"}),
    "market":("markets", "memory", {"market.report"}),
    "jurisdiction":("jurisdiction", "memory", {"jurisdiction.evaluation"}),
    "goal":("goal_planning", "memory", {"goal.inference"}),
    "dialect":("dialect", "memory", {"dialect.dictionary","dialect.packet","dialect.ast"}),
    "survival":("survival", "memory", {"survival.fit","survival.forecast"}),
    "spectral":("spectral", "memory", {"spectral.analysis"}),
    "conjecture":("conjectures", "simulation", {"conjecture.search","conjecture.check"}),
    "automata":("automata", "simulation", {"automata.model","automata.comparison"}),
    "prior_art":("prior_art", "memory", {"prior_art.matrix","prior_art.draft"}),
    "chaos":("chaos", "simulation", {"chaos.run"}),
    "hardware":("hardware", "memory", {"hardware.analysis"}),
    "structuring":("structuring", "simulation", {"structuring.optimization"}),
    "governor":("governor", "memory", {"governor.review"}),
    "voice":("voice", "memory", {"voice.final","voice.assistance"}),
    "spatial":("spatial", "artifact_execution", {"spatial.graph"}),
    "consolidation":("consolidation", "memory", {"consolidation.memory","consolidation.recall"}),
    "adaptive":("adaptive", "memory", {"adaptive.review"}),
    "royalty":("royalties", "shared_patterns", {"royalty.attribution"}),
    "shield":("extraction_shield", "memory", {"shield.assessment"}),
    "compute":("compute_economics", "precompute", {"compute.plan","compute.compatibility"}),
}


def scopes(references):
    return sorted({ADAPTERS[x.family][1] for x in references if ADAPTERS[x.family][1]})


async def analysis_context(ctx, reference: Computation):
    module_name, consent, kinds = ADAPTERS[reference.family]
    if consent: await ctx.require_consent(consent)
    descriptor = await ctx.store.describe(reference.record_id)
    if descriptor["kind"] not in kinds:
        raise ValueError("Computation family does not match the authorized record kind")
    module = import_module("skylee.sovereign."+module_name)
    value = await module.analysis_context(ctx,reference.record_id)
    return {**value,"record_id":str(reference.record_id),"replay_adapter":reference.family,
            "citation":f"[Record:{reference.record_id}:0]"}
