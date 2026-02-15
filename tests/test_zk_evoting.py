"""
Tests for the zero-knowledge e-voting system.

Covers:
- Scalar and ECPoint arithmetic
- Pedersen commitments (creation, opening, homomorphic addition)
- Schnorr proofs of knowledge
- Disjunctive ZK proofs (vote ∈ {0,1})
- Ballot creation and verification
- Voter registration (including duplicate / double-vote rejection)
- Full election lifecycle (registration → voting → tallying → verification)
- Negative cases (tampered ballots, invalid proofs)
"""

import unittest

from zk_evoting.crypto import ECPoint, Scalar, G, H, CURVE_ORDER
from zk_evoting.commitments import PedersenCommitment
from zk_evoting.proofs import SchnorrProof, DisjunctiveProof
from zk_evoting.ballot import Ballot
from zk_evoting.voter import Voter, VoterRegistry
from zk_evoting.election import Election, ElectionPhase


# ===================================================================
# Scalar arithmetic
# ===================================================================
class TestScalar(unittest.TestCase):
    def test_addition(self):
        a = Scalar(10)
        b = Scalar(20)
        self.assertEqual((a + b).value, 30)

    def test_subtraction(self):
        a = Scalar(30)
        b = Scalar(10)
        self.assertEqual((a - b).value, 20)

    def test_multiplication(self):
        a = Scalar(6)
        b = Scalar(7)
        self.assertEqual((a * b).value, 42)

    def test_negation(self):
        a = Scalar(5)
        neg_a = -a
        self.assertEqual((a + neg_a).value, 0)

    def test_inverse(self):
        a = Scalar.random()
        inv_a = a.inv()
        self.assertEqual((a * inv_a).value, 1)

    def test_mod_reduction(self):
        a = Scalar(CURVE_ORDER + 5)
        self.assertEqual(a.value, 5)

    def test_serialisation_roundtrip(self):
        a = Scalar.random()
        b = Scalar.from_bytes(a.to_bytes())
        self.assertEqual(a, b)


# ===================================================================
# ECPoint arithmetic
# ===================================================================
class TestECPoint(unittest.TestCase):
    def test_generator_on_curve(self):
        # y^2 = x^3 + 7  (mod P)
        from zk_evoting.crypto import P, B
        lhs = pow(G.y, 2, P)
        rhs = (pow(G.x, 3, P) + B) % P
        self.assertEqual(lhs, rhs)

    def test_infinity_identity(self):
        inf = ECPoint.infinity()
        self.assertEqual(G + inf, G)
        self.assertEqual(inf + G, G)

    def test_negation(self):
        neg_G = -G
        result = G + neg_G
        self.assertTrue(result.is_infinity)

    def test_scalar_mul_identity(self):
        result = Scalar(1) * G
        self.assertEqual(result, G)

    def test_scalar_mul_zero(self):
        result = Scalar(0) * G
        self.assertTrue(result.is_infinity)

    def test_scalar_mul_order(self):
        result = Scalar(CURVE_ORDER) * G
        self.assertTrue(result.is_infinity)

    def test_double_equals_add(self):
        doubled = G + G
        scalar_doubled = Scalar(2) * G
        self.assertEqual(doubled, scalar_doubled)


# ===================================================================
# Pedersen commitments
# ===================================================================
class TestPedersenCommitment(unittest.TestCase):
    def test_create_and_open(self):
        pc = PedersenCommitment.create(42)
        self.assertTrue(pc.verify_opening())

    def test_commitment_to_zero(self):
        pc = PedersenCommitment.create(0)
        self.assertTrue(pc.verify_opening())

    def test_commitment_to_one(self):
        pc = PedersenCommitment.create(1)
        self.assertTrue(pc.verify_opening())

    def test_wrong_opening_fails(self):
        pc = PedersenCommitment.create(1)
        wrong = PedersenCommitment(
            commitment=pc.commitment,
            value=Scalar(2),
            blinding=pc.blinding,
        )
        self.assertFalse(wrong.verify_opening())

    def test_homomorphic_addition(self):
        pc1 = PedersenCommitment.create(3)
        pc2 = PedersenCommitment.create(5)
        pc_sum = pc1 + pc2
        self.assertEqual(pc_sum.value.value, 8)
        self.assertTrue(pc_sum.verify_opening())

    def test_different_blindings_produce_different_commitments(self):
        r1 = Scalar.random()
        r2 = Scalar.random()
        pc1 = PedersenCommitment.create(1, r1)
        pc2 = PedersenCommitment.create(1, r2)
        self.assertNotEqual(pc1.commitment, pc2.commitment)


# ===================================================================
# Schnorr proofs
# ===================================================================
class TestSchnorrProof(unittest.TestCase):
    def test_valid_proof(self):
        sk = Scalar.random()
        pk = sk * G
        proof = SchnorrProof.create(sk, pk)
        self.assertTrue(proof.verify())

    def test_proof_without_explicit_pk(self):
        sk = Scalar.random()
        proof = SchnorrProof.create(sk)
        self.assertTrue(proof.verify())

    def test_wrong_key_fails(self):
        sk = Scalar.random()
        wrong_sk = Scalar.random()
        pk = sk * G
        # Create a proof with the wrong secret key
        proof = SchnorrProof.create(wrong_sk, pk)
        self.assertFalse(proof.verify())


# ===================================================================
# Disjunctive (OR) proofs
# ===================================================================
class TestDisjunctiveProof(unittest.TestCase):
    def test_proof_for_zero(self):
        pc = PedersenCommitment.create(0)
        proof = DisjunctiveProof.create(pc.commitment, 0, pc.blinding)
        self.assertTrue(proof.verify(pc.commitment))

    def test_proof_for_one(self):
        pc = PedersenCommitment.create(1)
        proof = DisjunctiveProof.create(pc.commitment, 1, pc.blinding)
        self.assertTrue(proof.verify(pc.commitment))

    def test_invalid_value_raises(self):
        pc = PedersenCommitment.create(0)
        with self.assertRaises(ValueError):
            DisjunctiveProof.create(pc.commitment, 2, pc.blinding)

    def test_wrong_commitment_fails(self):
        pc0 = PedersenCommitment.create(0)
        pc1 = PedersenCommitment.create(1)
        proof = DisjunctiveProof.create(pc0.commitment, 0, pc0.blinding)
        # Verify against a different commitment
        self.assertFalse(proof.verify(pc1.commitment))


# ===================================================================
# Ballot
# ===================================================================
class TestBallot(unittest.TestCase):
    def test_valid_ballot_yes(self):
        voter = Voter.generate("test_voter")
        ballot, _ = Ballot.cast("test_voter", 1, voter.secret_key, voter.public_key)
        self.assertTrue(ballot.verify())

    def test_valid_ballot_no(self):
        voter = Voter.generate("test_voter")
        ballot, _ = Ballot.cast("test_voter", 0, voter.secret_key, voter.public_key)
        self.assertTrue(ballot.verify())

    def test_invalid_vote_value(self):
        voter = Voter.generate("test_voter")
        with self.assertRaises(ValueError):
            Ballot.cast("test_voter", 2, voter.secret_key, voter.public_key)

    def test_tampered_commitment_fails(self):
        voter = Voter.generate("test_voter")
        ballot, _ = Ballot.cast("test_voter", 1, voter.secret_key, voter.public_key)
        # Tamper with the commitment
        tampered = Ballot(
            voter_id=ballot.voter_id,
            commitment=ballot.commitment + G,  # add G to shift the commitment
            proof=ballot.proof,
        )
        self.assertFalse(tampered.verify())


# ===================================================================
# Voter registry
# ===================================================================
class TestVoterRegistry(unittest.TestCase):
    def test_register_and_lookup(self):
        registry = VoterRegistry()
        voter = Voter.generate("alice")
        registry.register(voter)
        self.assertTrue(registry.is_registered("alice"))
        self.assertEqual(registry.get_public_key("alice"), voter.public_key)

    def test_duplicate_registration_fails(self):
        registry = VoterRegistry()
        voter = Voter.generate("alice")
        registry.register(voter)
        with self.assertRaises(ValueError):
            registry.register(voter)

    def test_double_vote_fails(self):
        registry = VoterRegistry()
        voter = Voter.generate("alice")
        registry.register(voter)
        registry.mark_voted("alice")
        with self.assertRaises(ValueError):
            registry.mark_voted("alice")

    def test_unregistered_vote_fails(self):
        registry = VoterRegistry()
        with self.assertRaises(ValueError):
            registry.mark_voted("unknown")


# ===================================================================
# Full election lifecycle
# ===================================================================
class TestElection(unittest.TestCase):
    def _run_election(self, votes: list[int]) -> Election:
        """Helper: run a complete election with the given votes."""
        election = Election("Test question?")
        voters = [Voter.generate(f"voter_{i}") for i in range(len(votes))]

        for v in voters:
            election.register_voter(v)
        election.open_voting()

        for voter, vote in zip(voters, votes):
            election.cast_ballot(voter, vote)

        election.close_voting()
        return election

    def test_simple_election(self):
        election = self._run_election([1, 0, 1, 1, 0])
        result = election.tally()
        self.assertEqual(result.yes_votes, 3)
        self.assertEqual(result.no_votes, 2)
        self.assertEqual(result.total_votes, 5)
        self.assertTrue(result.all_ballots_valid)
        self.assertTrue(election.verify_result())

    def test_all_yes(self):
        election = self._run_election([1, 1, 1])
        result = election.tally()
        self.assertEqual(result.yes_votes, 3)
        self.assertEqual(result.no_votes, 0)
        self.assertTrue(election.verify_result())

    def test_all_no(self):
        election = self._run_election([0, 0, 0])
        result = election.tally()
        self.assertEqual(result.yes_votes, 0)
        self.assertEqual(result.no_votes, 3)
        self.assertTrue(election.verify_result())

    def test_single_voter(self):
        election = self._run_election([1])
        result = election.tally()
        self.assertEqual(result.yes_votes, 1)
        self.assertTrue(election.verify_result())

    def test_phase_enforcement(self):
        election = Election("Test?")
        voter = Voter.generate("v1")
        election.register_voter(voter)

        # Cannot cast before voting is open
        with self.assertRaises(RuntimeError):
            election.cast_ballot(voter, 1)

        election.open_voting()

        # Cannot register during voting
        with self.assertRaises(RuntimeError):
            election.register_voter(Voter.generate("v2"))

    def test_double_vote_rejected(self):
        election = Election("Test?")
        voter = Voter.generate("v1")
        election.register_voter(voter)
        election.open_voting()
        election.cast_ballot(voter, 1)

        with self.assertRaises(ValueError):
            election.cast_ballot(voter, 0)

    def test_unregistered_voter_rejected(self):
        election = Election("Test?")
        registered = Voter.generate("registered")
        unregistered = Voter.generate("unregistered")
        election.register_voter(registered)
        election.open_voting()

        with self.assertRaises(ValueError):
            election.cast_ballot(unregistered, 1)

    def test_credential_mismatch_rejected(self):
        election = Election("Test?")
        voter = Voter.generate("v1")
        election.register_voter(voter)
        election.open_voting()

        # Create an impostor with the same voter_id but different keys
        impostor = Voter.generate("impostor")
        impostor_with_stolen_id = Voter(
            voter_id="v1",
            secret_key=impostor.secret_key,
            public_key=impostor.public_key,
        )

        with self.assertRaises(ValueError):
            election.cast_ballot(impostor_with_stolen_id, 1)


if __name__ == "__main__":
    unittest.main()
