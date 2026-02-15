#!/usr/bin/env python3
"""
Zero-Knowledge E-Voting Demo
=============================

Runs a complete election with 5 voters, demonstrating:
- Voter registration with cryptographic credentials
- Ballot casting with ZK proofs (vote ∈ {0,1} + voter eligibility)
- Homomorphic tallying (sum encrypted votes without decryption)
- Independent public verification of the result
"""

from zk_evoting import Election, Voter


def main() -> None:
    print("=" * 62)
    print("  Zero-Knowledge E-Voting System Demo")
    print("=" * 62)

    # ---------------------------------------------------------------
    # 1. Setup
    # ---------------------------------------------------------------
    question = "Should we adopt the new community park proposal?"
    election = Election(question)
    print(f"\nElection question: {question}\n")

    # ---------------------------------------------------------------
    # 2. Registration
    # ---------------------------------------------------------------
    print("--- Phase 1: Voter Registration ---")
    voter_names = ["Alice", "Bob", "Carol", "Dave", "Eve"]
    voters = []
    for name in voter_names:
        voter = Voter.generate(name)
        election.register_voter(voter)
        voters.append(voter)
        pk_hex = voter.public_key.to_bytes().hex()[:24] + "..."
        print(f"  Registered: {name:8s}  pk={pk_hex}")

    print(f"\n  Total registered voters: {election.registry.registered_count}")

    # ---------------------------------------------------------------
    # 3. Voting
    # ---------------------------------------------------------------
    election.open_voting()
    print("\n--- Phase 2: Voting (ballots are encrypted + ZK-proven) ---")

    #                Alice=Yes, Bob=No, Carol=Yes, Dave=Yes, Eve=No
    votes = [1, 0, 1, 1, 0]

    for voter, vote in zip(voters, votes):
        ballot = election.cast_ballot(voter, vote)
        label = "Yes" if vote == 1 else "No "
        commitment_hex = ballot.commitment.to_bytes().hex()[:24] + "..."
        valid = ballot.verify()
        print(
            f"  {voter.voter_id:8s} cast ballot  "
            f"(ZK proof valid: {valid})  "
            f"commitment={commitment_hex}"
        )

    # ---------------------------------------------------------------
    # 4. Tallying
    # ---------------------------------------------------------------
    election.close_voting()
    print("\n--- Phase 3: Tallying (homomorphic sum of commitments) ---")
    result = election.tally()

    print(f"\n  Question : {result.question}")
    print(f"  Yes votes: {result.yes_votes}")
    print(f"  No  votes: {result.no_votes}")
    print(f"  Total    : {result.total_votes}")
    print(f"  All ballot proofs valid: {result.all_ballots_valid}")

    # ---------------------------------------------------------------
    # 5. Public verification
    # ---------------------------------------------------------------
    print("\n--- Phase 4: Independent Public Verification ---")
    verified = election.verify_result()
    print(f"  Election result verified: {verified}")

    # ---------------------------------------------------------------
    # Summary
    # ---------------------------------------------------------------
    print("\n" + "=" * 62)
    if result.yes_votes > result.no_votes:
        outcome = "APPROVED"
    elif result.yes_votes < result.no_votes:
        outcome = "REJECTED"
    else:
        outcome = "TIE"
    print(f"  Outcome: {outcome} ({result.yes_votes}-{result.no_votes})")
    print("=" * 62)

    print("\nKey privacy guarantees demonstrated:")
    print("  - Individual votes are hidden inside Pedersen commitments")
    print("  - ZK proofs ensure each vote is valid (0 or 1) without")
    print("    revealing which")
    print("  - Homomorphic tallying computes the result without ever")
    print("    decrypting individual ballots")
    print("  - Anyone can verify the result using only public data")


if __name__ == "__main__":
    main()
