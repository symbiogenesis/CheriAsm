(* SPDX-License-Identifier: Apache-2.0 *)
From Stdlib Require Import Arith.PeanoNat Bool.Bool ZArith Lia.
Require Import ExpressionSource.
Import HoldFast_Expression.

Module ExpressionProof.

(* Each binary pair reduces on equal precedence, including different
   operators of the same rank. A tighter incoming operation pushes. *)
Theorem precedence_spec : forall top token,
  5 <= top <= 14 -> 5 <= token <= 14 ->
  f_Infix top token =
  if f_Priority token <=? f_Priority top then 4 else token + 16.
Proof.
  intros top token Ht Hn.
  assert (T : (5 <=? top) = true) by (apply Nat.leb_le; lia).
  assert (N : (f_Priority token =? 0) = false).
  { apply Nat.eqb_neq. unfold f_Priority.
    assert (A : (token <? 5) = false) by (apply Nat.ltb_ge; lia).
    pose proof (Nat.div_mod token 2 ltac:(lia)).
    pose proof (Nat.mod_upper_bound token 2 ltac:(lia)).
    rewrite A. destruct (token <=? 7), (token <? 12); lia. }
  unfold f_Infix. cbv zeta. rewrite T, N.
  destruct (f_Priority token <=? f_Priority top); reflexivity.
Qed.

Definition signed (negative : bool) (magnitude : nat) : Z :=
  if negative then (-Z.of_nat magnitude)%Z else Z.of_nat magnitude.

Definition decode (value : nat) : Z :=
  signed (value mod 2 =? 1) ((value - 16) / 2).

Theorem signed_spec : forall negative magnitude,
  16 <= f_SignedValue negative magnitude /\
  decode (f_SignedValue negative magnitude) = signed negative magnitude.
Proof.
  intros negative magnitude. unfold decode, f_SignedValue, signed.
  destruct negative, (magnitude =? 0) eqn:H; cbv iota;
    try apply Nat.eqb_eq in H;
    match goal with |- context [?v mod 2] =>
      pose proof (Nat.div_mod v 2 ltac:(lia));
      pose proof (Nat.mod_upper_bound v 2 ltac:(lia));
      pose proof (Nat.div_mod (v - 16) 2 ltac:(lia));
      pose proof (Nat.mod_upper_bound (v - 16) 2 ltac:(lia));
      destruct (v mod 2 =? 1) eqn:R
    end;
    first [apply Nat.eqb_eq in R | apply Nat.eqb_neq in R]; lia.
Qed.

Theorem sum_spec : forall a x b y,
  decode (f_Sum a x b y) = (signed a x + signed b y)%Z.
Proof.
  intros a x b y. unfold f_Sum. cbv zeta.
  destruct a, b, (y <=? x) eqn:H; cbv iota;
    rewrite (proj2 (signed_spec _ _)); unfold signed; cbv iota;
    first [apply Nat.leb_le in H | apply Nat.leb_gt in H]; lia.
Qed.

Theorem prefix_spec : forall negative magnitude,
  let value := signed negative magnitude in
  decode (f_ExprUnary 2 negative magnitude) = value /\
  decode (f_ExprUnary 3 negative magnitude) = (-value)%Z /\
  decode (f_ExprUnary 4 negative magnitude) = (-value - 1)%Z.
Proof.
  intros negative magnitude. unfold f_ExprUnary.
  destruct negative; cbv beta iota zeta delta [Nat.eqb];
    rewrite sum_spec, (proj2 (signed_spec _ _)), (proj2 (signed_spec _ _));
    unfold signed; cbv iota; lia.
Qed.

(* Bounds and reconstruction uniquely determine the floor quotient and
   the signed remainder, including the case of exact division. *)
Theorem division_spec : forall a x b y strict,
  y <> 0 ->
  let q := decode (f_Divide true (xorb a b) x b y strict) in
  let r := decode (f_Divide false (xorb a b) x b y strict) in
  (signed a x = signed b y * q + r)%Z /\
  (if b then (-Z.of_nat y < r <= 0)%Z else (0 <= r < Z.of_nat y)%Z).
Proof.
  intros a x b y strict H. unfold f_Divide.
  pose proof (Nat.div_mod x y H) as E.
  pose proof (Nat.mod_upper_bound x y H) as B.
  rewrite (proj2 (Nat.eqb_neq _ _) H). cbv iota zeta.
  destruct a, b, (x mod y =? 0) eqn:R; cbv beta iota delta [xorb];
    repeat rewrite (proj2 (signed_spec _ _)); unfold signed; cbv iota;
    first [apply Nat.eqb_eq in R | apply Nat.eqb_neq in R]; nia.
Qed.

Theorem displacement_spec : forall a x b y,
  decode (f_Displacement a x b y) = (signed a x - signed b y)%Z.
Proof.
  intros a x b y. unfold f_Displacement. rewrite sum_spec.
  destruct a, b; unfold signed; cbv iota; lia.
Qed.

Theorem read_spec : forall span isSigned pattern,
  let code := f_ReadOperand span isSigned pattern in
  (span <= pattern -> code = 0) /\
  (pattern < span ->
    16 <= code /\
    decode code =
    if isSigned && (span / 2 <=? pattern)
    then (Z.of_nat pattern - Z.of_nat span)%Z else Z.of_nat pattern).
Proof.
  intros span isSigned pattern code. unfold code, f_ReadOperand. cbv zeta.
  destruct (span <=? pattern) eqn:P; cbv iota.
  - apply Nat.leb_le in P. intuition lia.
  - apply Nat.leb_gt in P. split; [lia |]. intros H.
    destruct isSigned, (span / 2 <=? pattern); cbv beta iota delta [andb];
      split; first [apply (proj1 (signed_spec _ _)) | rewrite (proj2 (signed_spec _ _)); unfold signed; cbv iota; lia].
Qed.

Theorem permit_spec : forall include code first second,
  f_Permit include code first second = 1 <->
    16 <= code /\ (include = true <-> code = first \/ code = second).
Proof.
  intros include code first second. unfold f_Permit. cbv zeta.
  destruct include, (16 <=? code) eqn:B, (code =? first) eqn:F, (code =? second) eqn:S;
    cbv iota; first [apply Nat.leb_le in B | apply Nat.leb_gt in B];
    first [apply Nat.eqb_eq in F | apply Nat.eqb_neq in F];
    first [apply Nat.eqb_eq in S | apply Nat.eqb_neq in S];
    intuition (try discriminate; lia).
Qed.

End ExpressionProof.
