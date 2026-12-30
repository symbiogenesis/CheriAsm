(* SPDX-License-Identifier: Apache-2.0 *)
(* ElfSource is the translation of the current ELF policy. *)
From Stdlib Require Import Arith.PeanoNat Bool.Bool Lia.
Require Import ElfSource.
Import HoldFast_Elf.

Module ElfProof.

Theorem load_extent : forall file physical stored memory length,
  f_LoadExtent file physical stored memory length = true <->
  stored <= memory /\ file + stored <= length /\ physical + memory <= 18446744073709551616.
Proof.
  intros. unfold f_LoadExtent, f_ContainsExtent.
  match goal with |- _ <-> ?P => change ((stored <=? memory) && (file + stored <=? length) &&
          (physical + memory <=? 18446744073709551616) = true <-> P) end.
  rewrite !andb_true_iff, !Nat.leb_le. tauto.
Qed.

(* A successful carrier covers the complete section in stored bytes.
   An overlapping previous load cannot coexist with a successful result. *)
Theorem carrier_spec : forall a n p m s flags file loaded,
  3 <= f_Carrier a n p m s flags file loaded <->
  0 < m /\ p < a + n /\ a < p + m /\ loaded = false /\
  p <= a /\ a + n <= p + s /\ flags mod 8 = 4.
Proof.
  intros. unfold f_Carrier.
  set (skip := (m =? 0) || (a + n <=? p) || (p + m <=? a)).
  set (covers := (p <=? a) && (a + n <=? p + s) && (flags mod 8 =? 4)).
  assert (S : skip = false <-> 0 < m /\ p < a + n /\ a < p + m).
  { unfold skip. rewrite !orb_false_iff, Nat.eqb_neq, !Nat.leb_gt. lia. }
  assert (C : covers = true <-> p <= a /\ a + n <= p + s /\ flags mod 8 = 4).
  { unfold covers. rewrite !andb_true_iff, !Nat.leb_le, Nat.eqb_eq. tauto. }
  match goal with |- _ <-> ?P => change (3 <= (if skip then 0 else if loaded then 1 else
            if covers then file + (a - p) + 3 else 2) <-> P) end.
  destruct skip, loaded, covers; intuition (try discriminate; lia).
Qed.

(* After removing the three status codes the slice stays within the
   declared file-backed part, including a section ending at its limit. *)
Theorem carrier_bounds : forall a n p m s flags file loaded,
  let result := f_Carrier a n p m s flags file loaded in
  3 <= result ->
  result - 3 = file + (a - p) /\ file <= result - 3 /\ result - 3 + n <= file + s.
Proof.
  intros a n p m s flags file loaded result ok.
  pose proof (proj1 (carrier_spec a n p m s flags file loaded) ok) as H.
  unfold result, f_Carrier in *.
  repeat match goal with
  | |- context [if ?test then _ else _] => destruct test
  end; lia.
Qed.

End ElfProof.
