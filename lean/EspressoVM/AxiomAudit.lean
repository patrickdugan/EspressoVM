import EspressoVM.Assumptions
import EspressoVM.Policy
import EspressoVM.Disclosure
import EspressoVM.Provenance
import EspressoVM.WrapperInterface
import EspressoVM.StateMachine
import EspressoVM.Certificate
import EspressoVM.ArrangementBounds
import EspressoVM.QromExposureBounds
import EspressoVM.ScriptRefinement
import EspressoVM.ContestedInclusion
import EspressoVM.ReplicatedDisclosure
import EspressoVM.ByzantineDisclosure
import EspressoVM.SmallStepSettlement
import EspressoVM.GlobalChainSettlement
import EspressoVM.CumulativeFinality
import EspressoVM.BatchedSettlement
import EspressoVM.CorrelatedThermalBatch

/-!
Automated axiom inventory across every key theorem in the EspressoVM
compositional Lean 4.19.0 assurance framework.

CI checks that `sorryAx` never appears and no custom `axiom` exists.
-/
namespace EspressoVM

-- Policy
#print axioms conforms_implies_zero_diversion
#print axioms conforms_implies_conservation
#print axioms honest_conformance_enforces_dispute_window

-- Disclosure
#print axioms reservation_sticky
#print axioms replay_reservation_sticky
#print axioms quarantine_sticky
#print axioms replay_quarantine_sticky
#print axioms permits_agree_across_extension
#print axioms domain_isolation

-- Provenance
#print axioms stack_pool_selection
#print axioms matched_value_inside
#print axioms matched_removal_preserves_partition
#print axioms fixed_roll_preserves_original_region
#print axioms short_number_ne_digest
#print axioms key_gate_excludes_original_surplus
#print axioms accepted_gate_forces_every_selection_original
#print axioms accepted_gate_forces_all_event_flags
#print axioms clean_stack_forces_witness_count
#print axioms reduced_candidate_witness_counts

-- WrapperInterface
#print axioms branch_park
#print axioms branch_key_survives
#print axioms restore_selected_key
#print axioms branch_key_isolation
#print axioms sighash_non_invariance
#print axioms conditional_wrapper_conformance
#print axioms wrapper_witness_counts

-- StateMachine
#print axioms step_preserves_policy
#print axioms reach_preserves_policy
#print axioms step_preserves_custody_safe
#print axioms reach_from_funded_custody_safe
#print axioms custody_safety_does_not_imply_completion

-- Certificate
#print axioms reject_script_mismatch
#print axioms reject_policy_mismatch
#print axioms reject_dependency_mismatch
#print axioms reject_scope_mismatch
#print axioms reject_unfinished_proof
#print axioms reject_crypto_with_open_obligations
#print axioms verifyCert_sound

-- ArrangementBounds (EspressoVM-10 + SHZ-ESPRESSO-02: ALL SIX reduced candidates — 8-pos 422/224 n=74 & 9-pos 424 n=56/n=48)
#print axioms tagPoolRun422_of_depth
#print axioms tagPoolRunDepth422_of_run
#print axioms tagPoolRun422_properties
#print axioms tagPoolRun224_of_depth
#print axioms tagPoolRunDepth224_of_run
#print axioms tagPoolRun224_properties
#print axioms tagPoolRun424_of_depth
#print axioms tagPoolRunDepth424_of_run
#print axioms tagPoolRun424_properties
#print axioms forward_tag_hash_no_extra_422
#print axioms forward_tag_hash_no_extra_224
#print axioms forward_tag_hash_no_extra_424
#print axioms distinct_orders_le_arrangements
#print axioms conditional_arrangement_union_bound
#print axioms witness_422_n74_accepted
#print axioms witness_224_n74_accepted
#print axioms witness_n74_one_byte_bound
#print axioms witness_424_n56_accepted
#print axioms witness_424_n48_accepted
#print axioms witness_424_one_byte_bounds

-- QromExposureBounds (SHZ-ESPRESSO-02: classical multi-query & idealized QROM exposure-window bounds + 128-bit gap)
#print axioms classical_multi_query_union_bound
#print axioms qrom_window_extension_monotone
#print axioms qrom_arrangement_cap_monotone
#print axioms qrom_halves_classical_exponent
#print axioms reduced_wrappers_cannot_meet_128bit_qrom
#print axioms all_six_reduced_wrappers_qrom_gap
#print axioms bitvm_dispute_window_amplifies_qrom_exposure

-- ScriptRefinement (EspressoVM-10: CScriptNum 4-byte consensus & small-step altstack)
#print axioms cscriptnum_rejects_five_bytes
#print axioms neg_zero_consensus_vs_policy
#print axioms canonical_zero_and_one_accepted
#print axioms stepOp_altfree_preserves_alt
#print axioms altfree_program_preserves_altstack
#print axioms smallstep_dual_pool_refinement

-- ContestedInclusion (EspressoVM-11: delayed inclusion, reorg, availability & 260k-sat regression)
#print axioms contested_recovery_preserves_principal
#print axioms inclusion_bound_is_tight
#print axioms reorg_erodes_effective_dispute_window
#print axioms missing_destination_binding_permits_zero_delay_frontrun
#print axioms unavailability_permits_csv_diversion
#print axioms regtest_260000_sat_censorship_regression

-- ReplicatedDisclosure (EspressoVM-11: quorum consistency, recovery, partition, rollback & split-brain)
#print axioms quorum_intersection
#print axioms replicated_quorum_consistency
#print axioms exact_byte_recovery_unique
#print axioms partition_unavailability_preserves_consistency
#print axioms rollback_violates_replicated_consistency
#print axioms split_brain_nonintersecting_violates_consistency

-- SmallStepSettlement (EspressoVM-12: small-step transitions, reorg eviction & concurrent multi-claim isolation)
#print axioms smallstep_preserves_policy
#print axioms smallreach_preserves_policy
#print axioms smallstep_preserves_invariant
#print axioms smallreach_from_funded_invariant
#print axioms smallstep_csv_cannot_preempt_before_maturity
#print axioms smallstep_csv_blocked_while_recovery_confirmed
#print axioms smallstep_conditional_settlement_safety
#print axioms smallstep_regtest_260000_sat_censorship_trace
#print axioms smallstep_tracks_availability_delay_safety_independently
#print axioms multi_step_isolates_other_claims
#print axioms multi_reach_projects_to_single_claim
#print axioms multi_reach_preserves_disjoint_outpoints
#print axioms multi_claim_isolation_censored_a_safe_b

-- GlobalChainSettlement (EspressoVM-13: shared chain, blockId, k-confirmation finality, correlated reorgs & capacity coupling)
#print axioms global_step_preserves_policy
#print axioms global_reach_preserves_policy
#print axioms global_step_preserves_invariant
#print axioms global_k_final_survives_bounded_reorg
#print axioms global_bounded_reorg_finality_preserves_principal
#print axioms global_unbounded_reorg_breaks_k_finality
#print axioms global_regtest_260000_sat_censorship_preserved
#print axioms global_policy_safety_remains_isolated_under_shared_chain
#print axioms global_correlated_reorg_couples_multi_claim_eviction
#print axioms global_shared_capacity_couples_concurrent_liveness

-- ByzantineDisclosure (EspressoVM-13: BFT 2Q > N+f, Q <= N-f, N=4/Q=3, N=7/Q=5, equivocation & epoch reconfiguration)
#print axioms bft_quorum_intersection_honest
#print axioms bft_quorum_safety_under_equivocation
#print axioms bft_availability_under_f_faults
#print axioms bft_configurations_n4_q3_and_n7_q5
#print axioms bft_cft_n3_q2_broken_by_one_equivocator
#print axioms bft_n4_q3_broken_by_two_equivocators
#print axioms bft_reconfiguration_epoch_safety

-- CumulativeFinality (EspressoVM-14: cumulative shallow reorgs, common-prefix refinement, premise audit & correlated capacity bounds)
#print axioms cumulative_shallow_reorgs_break_per_step_bound
#print axioms common_prefix_to_global_reach
#print axioms cumulative_reorg_height_lower_bound
#print axioms cumulative_reorg_budget_implies_common_prefix
#print axioms common_prefix_finality_preserves_principal
#print axioms cumulative_reorg_budget_preserves_principal
#print axioms common_prefix_strictly_weaker_than_hnoCompoundBelow
#print axioms correlated_multi_claim_capacity_ceiling
#print axioms correlated_multi_claim_capacity_pigeonhole_starvation
#print axioms correlated_reorg_plus_capacity_amplifies_exposure
#print axioms audit_global_bounded_reorg_premises_complete

-- BatchedSettlement (EspressoVM-15: batch conservation, per-trade isolation, aggregate binding, batch reorg & stateful PQ counters)
#print axioms batch_conservation_of_value
#print axioms batch_net_payout_le_escrow
#print axioms batch_trade_isolation_under_update
#print axioms batch_dispute_on_trade_i_preserves_trade_j_conservation
#print axioms aggregate_proof_binds_every_trade
#print axioms single_trade_tamper_invalidates_aggregate_root
#print axioms batch_single_tx_beats_per_trade_capacity_starvation
#print axioms batch_cumulative_reorg_budget_preserves_all_trades
#print axioms batch_reorg_eviction_requires_one_reinclusion_slot
#print axioms atomic_reservation_preserves_invariant
#print axioms stateful_trace_no_leaf_reuse
#print axioms epoch_handover_preserves_counter_floor
#print axioms rollback_permits_stateful_leaf_reuse
#print axioms exhaustion_triggers_stateless_fallback_without_leaf_reuse
#print axioms rust_and_python_mldsa_quorum_bounds_invariant

-- CorrelatedThermalBatch (EspressoVM-16: thermal hysteresis, correlated outages, recursive batch folding, claim binding & persistent vs stateless PQ auth)
#print axioms thermal_budget_below_trip_prevents_latch
#print axioms thermal_trip_induces_hysteretic_latch
#print axioms latch_persists_above_recovery_threshold
#print axioms latch_induces_correlated_failure_run
#print axioms correlated_run_failure_exceeds_iid_product
#print axioms campaign_reliability_strictly_bounded_by_per_claim
#print axioms batch_bilateral_netting_preserves_total_value
#print axioms multi_batch_epoch_conservation
#print axioms recursive_binary_tree_preserves_batch_conservation
#print axioms recursive_binary_tree_leaf_tamper_invalidates_root
#print axioms independent_claim_root_prevents_cross_batch_replay
#print axioms concurrent_batch_isolation_under_correlated_outage
#print axioms persistent_counter_crash_recovery_prevents_reuse
#print axioms volatile_crash_rollback_permits_leaf_reuse
#print axioms stateless_auth_immune_to_storage_rollback

end EspressoVM
