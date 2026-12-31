(* SPDX-License-Identifier: Apache-2.0 *)
From Stdlib Require Import Arith.PeanoNat Bool.Bool Lia.
Require Import LayoutSource.
Import HoldFast_Layout.

Module LayoutProof.

Theorem advance_spec : forall base here size budget host,
  let result := f_Advance base here size budget host in
  (7 <= result <->
    (budget = 0 \/ here + size <= base + budget) /\
    here < 18446744073709551616 /\ here + size <= 18446744073709551616 /\
    here + size <= base + host) /\
  (7 <= result -> result - 7 = here + size).
Proof.
  intros base here size budget host result. unfold result, f_Advance.
  set (space := 18446744073709551616).
  set (over := negb (budget =? 0) && (base + budget <? here + size)).
  set (wrap := (space <=? here) || (space <? here + size)).
  assert (B : over = false <-> budget = 0 \/ here + size <= base + budget).
  { unfold over. rewrite andb_false_iff, negb_false_iff, Nat.eqb_eq, Nat.ltb_ge. tauto. }
  assert (W : wrap = false <-> here < space /\ here + size <= space).
  { unfold wrap. rewrite orb_false_iff, Nat.leb_gt, Nat.ltb_ge. tauto. }
  match goal with |- _ => change
      (let result := if over then 3 else if wrap then 5 else
                    if base + host <? here + size then 6 else here + size + 7 in
       (7 <= result <-> (budget = 0 \/ here + size <= base + budget) /\
         here < space /\ here + size <= space /\ here + size <= base + host) /\
       (7 <= result -> result - 7 = here + size)) end.
  destruct over, wrap, (base + host <? here + size) eqn:H;
    first [apply Nat.ltb_lt in H | apply Nat.ltb_ge in H]; intuition (try discriminate; lia).
Qed.

(* Padding always lies within one boundary and reaches a multiple. *)
Theorem padding_spec : forall here width,
  width <> 0 ->
  f_Padding here width < width /\ (here + f_Padding here width) mod width = 0.
Proof.
  intros here width H. unfold f_Padding.
  destruct (width =? 0) eqn:W.
  { apply Nat.eqb_eq in W. contradiction. }
  cbv iota zeta. pose proof (Nat.mod_upper_bound here width H).
  destruct (here mod width =? 0) eqn:R.
  - apply Nat.eqb_eq in R. rewrite Nat.add_0_r. lia.
  - apply Nat.eqb_neq in R. split; [lia |].
    rewrite Nat.add_mod by assumption.
    rewrite (Nat.mod_small (width - here mod width) width) by lia.
    replace (here mod width + (width - here mod width)) with width by lia.
    apply Nat.mod_same. assumption.
Qed.

Theorem padding_minimal : forall here width other,
  width <> 0 -> (here + other) mod width = 0 -> f_Padding here width <= other.
Proof.
  intros here width other H A.
  pose proof (padding_spec here width H) as [P M].
  destruct (Nat.le_gt_cases (f_Padding here width) other); [assumption |].
  replace (here + f_Padding here width) with (here + other + (f_Padding here width - other))
    in M by lia.
  rewrite Nat.add_mod in M by assumption. rewrite A, Nat.add_0_l in M.
  rewrite Nat.mod_mod in M by assumption. rewrite Nat.mod_small in M by lia. lia.
Qed.

End LayoutProof.
