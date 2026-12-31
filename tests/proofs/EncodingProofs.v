(* SPDX-License-Identifier: Apache-2.0 *)
(* EncodingSource is the translation of src/holdfast/encoding.hf from this invocation. *)
From Stdlib Require Import Arith.PeanoNat Bool.Bool Lia.
Require Import EncodingSource.
Import HoldFast_Encoding.

Module EncodingProof.

(* The input is sign and magnitude. Zero has only the nonnegative spelling. *)
Definition admissible (span align : nat) (signed negative : bool) (m : nat) : Prop :=
  align <> 0 /\ m mod align = 0 /\
  if negative then signed = true /\ 0 < m <= span / 2
  else m < (if signed then span / 2 else span).

Theorem fit_spec : forall span align signed negative m,
  let bits := f_Fit span align signed negative m in
  let ok := admissible span align signed negative m in
  (bits < span <-> ok) /\
  (bits = span <-> ~ ok) /\
  (ok -> bits = if negative then span - m else m).
Proof.
  intros span align signed negative m bits ok.
  unfold bits, ok, admissible, f_Fit.
  destruct (align =? 0) eqn:A.
  - apply Nat.eqb_eq in A. cbv iota. lia.
  - apply Nat.eqb_neq in A.
    destruct (m mod align =? 0) eqn:M.
    2: { apply Nat.eqb_neq in M. cbv iota. lia. }
    apply Nat.eqb_eq in M.
    assert (H : span / 2 <= span) by (apply Nat.Div0.div_le_upper_bound; lia).
    destruct negative, signed; cbv iota.
    + destruct (m <=? span) eqn:L; cbv iota.
      * apply Nat.leb_le in L. destruct (m <=? span / 2) eqn:B.
        -- apply Nat.leb_le in B. lia.
        -- apply Nat.leb_gt in B. lia.
      * apply Nat.leb_gt in L. lia.
    + intuition (try discriminate; lia).
    + destruct (m <? span) eqn:L; cbv iota.
      * apply Nat.ltb_lt in L. destruct (m <? span / 2) eqn:B.
        -- apply Nat.ltb_lt in B. lia.
        -- apply Nat.ltb_ge in B. lia.
      * apply Nat.ltb_ge in L. lia.
    + destruct (m <? span) eqn:L; cbv iota.
      * apply Nat.ltb_lt in L. lia.
      * apply Nat.ltb_ge in L. lia.
Qed.

Definition vacant (word src radix dst : nat) : Prop :=
  src <> 0 /\ radix <> 0 /\ dst <> 0 /\ (word / dst) mod radix = 0.

Theorem insert_spec : forall word value src radix dst,
  let packed := f_Insert word value src radix dst in
  let ok := vacant word src radix dst in
  (ok -> packed = word + ((value / src) mod radix) * dst) /\
  (~ ok -> packed = 4294967296).
Proof.
  intros word value src radix dst packed ok.
  set (test := negb (src =? 0) && negb (radix =? 0) && negb (dst =? 0) &&
               ((word / dst) mod radix =? 0)).
  assert (T : test = true <-> ok).
  { unfold test, ok, vacant.
    rewrite !andb_true_iff, !negb_true_iff, !Nat.eqb_neq, Nat.eqb_eq. tauto. }
  change packed with (if test then word + ((value / src) mod radix) * dst else 4294967296).
  destruct test; intuition discriminate.
Qed.

(* Low bits, the selected field and high bits account for the entire result. *)
Theorem insert_fields : forall word value src radix dst,
  vacant word src radix dst ->
  let packed := f_Insert word value src radix dst in
  packed mod dst = word mod dst /\
  (packed / dst) mod radix = (value / src) mod radix /\
  (packed / dst) / radix = (word / dst) / radix.
Proof.
  intros word value src radix dst H packed.
  unfold packed. rewrite (proj1 (insert_spec word value src radix dst) H).
  destruct H as [_ [R [D E]]].
  rewrite Nat.Div0.mod_add, Nat.div_add by assumption.
  set (q := word / dst) in *.
  set (field := (value / src) mod radix).
  assert (F : field < radix) by (apply Nat.mod_upper_bound; assumption).
  assert (Q : q = (q / radix) * radix).
  { rewrite Nat.mul_comm. pose proof (Nat.div_mod q radix R). lia. }
  replace (q + field) with (field + (q / radix) * radix) by lia.
  rewrite Nat.Div0.mod_add, Nat.div_add by assumption.
  rewrite (Nat.mod_small field radix F), (Nat.div_small field radix F). auto.
Qed.

(* The word capacity is an integral number of full fields and lower bits. *)
Theorem insert_bound : forall word value src radix dst blocks,
  vacant word src radix dst ->
  word < (dst * radix) * blocks ->
  f_Insert word value src radix dst < (dst * radix) * blocks.
Proof.
  intros word value src radix dst blocks H fits.
  pose proof (insert_fields word value src radix dst H) as [_ [_ high]].
  rewrite !Nat.Div0.div_div in high.
  set (base := dst * radix) in *.
  set (packed := f_Insert word value src radix dst) in *.
  assert (nonzero : base <> 0) by nia.
  assert (q : packed / base < blocks).
  { rewrite high. apply Nat.Div0.div_lt_upper_bound. exact fits. }
  pose proof (Nat.div_mod packed base nonzero).
  pose proof (Nat.mod_upper_bound packed base nonzero).
  nia.
Qed.

End EncodingProof.
