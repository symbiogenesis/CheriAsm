(* SPDX-License-Identifier: Apache-2.0 *)
(* ElfSource is the translation of the current ELF policy. *)
From Stdlib Require Import Arith.PeanoNat Bool.Bool Lia Lists.List.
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

(* Packing prepends one unsigned 64-bit word and preserves every higher word. *)
Definition unit64 := 18446744073709551616.

Theorem word_fields : forall low tail,
  low < unit64 ->
  f_Word low tail mod unit64 = low /\ f_Word low tail / unit64 = tail.
Proof.
  intros low tail L.
  assert (U : unit64 <> 0) by lia.
  change ((low + tail * unit64) mod unit64 = low /\ (low + tail * unit64) / unit64 = tail).
  rewrite Nat.Div0.mod_add, Nat.div_add by assumption.
  rewrite (Nat.mod_small low unit64 L), (Nat.div_small low unit64 L). auto.
Qed.

Fixpoint encodes (packed : nat) (words : list nat) : Prop :=
  match words with
  | nil => packed = 0
  | low :: rest => packed mod unit64 = low /\ encodes (packed / unit64) rest
  end.

Lemma prepend : forall low tail rest,
  low < unit64 -> encodes tail rest -> encodes (f_Word low tail) (low :: rest).
Proof.
  intros low tail rest L H.
  destruct (word_fields low tail L) as [M D].
  cbn [encodes]. rewrite M, D. auto.
Qed.

(* With ordinary field widths the program header is exactly seven words.
   Both address words agree, and file and memory length are identical. *)
Theorem program_fields : forall flags offset address size alignment,
  1 + 4294967296 * flags < unit64 ->
  offset < unit64 -> address < unit64 -> size < unit64 -> alignment < unit64 ->
  encodes (f_ProgramRecord flags offset address size alignment)
          ((1 + 4294967296 * flags) :: offset :: address :: address :: size :: size :: alignment :: nil).
Proof.
  intros flags offset address size alignment F O A S G.
  unfold f_ProgramRecord.
  do 6 (apply prepend; [assumption |]).
  change (alignment mod unit64 = alignment /\ alignment / unit64 = 0).
  split; [apply Nat.mod_small | apply Nat.div_small]; assumption.
Qed.

End ElfProof.
