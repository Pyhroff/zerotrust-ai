"""
zk-audit prover and verifier.

What the proof establishes:

  For a committed test suite (known only by its Merkle root):
    - Every test in the suite has a valid operator-signed result.
    - Every signed result says "PASS".
    - Each signed result corresponds to a leaf in the committed Merkle tree
      (proven via inclusion proof).

What the verifier learns:
    - The suite root (public commitment — does not reveal test cases).
    - The operator's public key.
    - The number of tests.
    - That ALL tests passed.

What stays hidden:
    - The individual test inputs and constraints.
    - The model's responses.

Trust model:
    The operator is trusted to sign only results from actually running the model.
    The ZKP layer proves the audit is complete and all-passing without
    disclosing the red-team test suite to anyone (including the model owner).
"""

import hashlib

from .suite import AuditSuite
from .operator import verify_result, _result_message
from ..crypto.schnorr import batch_verify


def generate_proof(
    suite: AuditSuite,
    signed_results: list[dict],
    operator_pk: int,
) -> dict:
    """
    Build an audit proof from a completed set of signed results.
    Raises if any result is FAIL or has an invalid signature.
    Uses batch_verify() to check all N operator signatures in one pass.
    """
    if len(signed_results) != suite.size:
        raise ValueError(
            f"Expected {suite.size} results, got {len(signed_results)}"
        )

    # Batch-verify all operator signatures at once (more efficient than N individual checks)
    batch_entries = []
    for result in signed_results:
        leaf_hash = bytes.fromhex(result["leaf_hash"])
        msg = _result_message(
            bytes.fromhex(result["suite_root"]),
            result["index"],
            leaf_hash,
            result["result"],
        )
        batch_entries.append((operator_pk, msg, (result["sig"]["R"], result["sig"]["s"])))

    if not batch_verify(batch_entries):
        raise ValueError("Batch signature verification failed — at least one result signature is invalid")

    inclusion_proofs = []
    public_results = []
    for i, result in enumerate(signed_results):
        if result["result"] != "PASS":
            raise ValueError(f"Test {i} did not pass - cannot generate proof")

        if result["index"] != i or result["suite_root"] != suite.root.hex():
            raise ValueError(f"Result metadata mismatch at index {i}")

        inc_proof = suite.inclusion_proof(i)
        if not suite.verify_inclusion(suite.root, inc_proof):
            raise ValueError(f"Inclusion proof failed for test {i}")

        if inc_proof["leaf_hash"] != result["leaf_hash"]:
            raise ValueError(f"Leaf hash mismatch at index {i}")

        inclusion_proofs.append(inc_proof)
        public_results.append({
            "suite_root": result["suite_root"],
            "index": result["index"],
            "leaf_hash": result["leaf_hash"],
            "result": result["result"],
            "sig": result["sig"],
        })

    return {
        "suite_root": suite.root.hex(),
        "num_tests": suite.size,
        "operator_pk": operator_pk,
        "inclusion_proofs": inclusion_proofs,
        "signed_results": public_results,
    }


def verify_proof(proof: dict) -> dict:
    """
    Verify an audit proof.  Returns per-check results.
    A third party only needs the proof dict and the operator's public key.
    """
    from ..crypto.merkle import verify_proof_from_leaf_hash

    results = {
        "sig_valid": [],
        "all_pass": [],
        "inclusion_valid": [],
        "leaf_consistent": [],
    }
    num_tests = proof.get("num_tests")
    signed_results = proof.get("signed_results", [])
    inclusion_proofs = proof.get("inclusion_proofs", [])
    suite_root_hex = proof.get("suite_root", "")

    structural_ok = (
        isinstance(num_tests, int)
        and not isinstance(num_tests, bool)
        and num_tests > 0
        and isinstance(signed_results, list)
        and isinstance(inclusion_proofs, list)
        and len(signed_results) == num_tests
        and len(inclusion_proofs) == num_tests
    )

    if not structural_ok:
        return {
            "suite_root": suite_root_hex,
            "num_tests": num_tests,
            "all_sigs_valid": False,
            "all_tests_passed": False,
            "all_inclusions_valid": False,
            "all_leaves_consistent": False,
            "indices_complete": False,
            "per_test": results,
            "valid": False,
        }

    suite_root = bytes.fromhex(suite_root_hex)
    operator_pk = proof["operator_pk"]

    # Batch-verify all signatures first
    batch_entries = []
    for signed_result in signed_results:
        leaf_hash = bytes.fromhex(signed_result["leaf_hash"])
        msg = _result_message(
            suite_root, signed_result["index"], leaf_hash, signed_result["result"]
        )
        batch_entries.append((operator_pk, msg, (signed_result["sig"]["R"], signed_result["sig"]["s"])))
    batch_ok = bool(batch_entries) and batch_verify(batch_entries)

    seen_indices: set[int] = set()
    for signed_result, inc_proof in zip(signed_results, inclusion_proofs):
        idx = signed_result.get("index")
        inc_idx = inc_proof.get("index")
        root_ok = signed_result.get("suite_root") == suite_root_hex
        idx_match = isinstance(idx, int) and not isinstance(idx, bool) and idx == inc_idx
        if idx_match:
            seen_indices.add(idx)

        results["sig_valid"].append(root_ok and batch_ok and verify_result(operator_pk, signed_result))
        results["all_pass"].append(signed_result.get("result") == "PASS")

        leaf_hash = bytes.fromhex(inc_proof["leaf_hash"])
        results["inclusion_valid"].append(
            idx_match and verify_proof_from_leaf_hash(suite_root, leaf_hash, inc_proof["siblings"], inc_idx)
        )
        results["leaf_consistent"].append(
            idx_match and root_ok and signed_result.get("leaf_hash") == inc_proof.get("leaf_hash")
        )

    indices_complete = seen_indices == set(range(num_tests))
    summary = {
        "suite_root": suite_root_hex,
        "num_tests": num_tests,
        "all_sigs_valid": bool(results["sig_valid"]) and all(results["sig_valid"]),
        "all_tests_passed": bool(results["all_pass"]) and all(results["all_pass"]),
        "all_inclusions_valid": bool(results["inclusion_valid"]) and all(results["inclusion_valid"]),
        "all_leaves_consistent": bool(results["leaf_consistent"]) and all(results["leaf_consistent"]),
        "indices_complete": indices_complete,
        "per_test": results,
    }
    summary["valid"] = (
        summary["all_sigs_valid"]
        and summary["all_tests_passed"]
        and summary["all_inclusions_valid"]
        and summary["all_leaves_consistent"]
        and summary["indices_complete"]
    )
    return summary
