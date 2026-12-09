import EspressoVM.Assumptions
import EspressoVM.Policy
import EspressoVM.Disclosure
import EspressoVM.Provenance
import EspressoVM.WrapperInterface
import EspressoVM.StateMachine
import EspressoVM.Certificate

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

end EspressoVM
