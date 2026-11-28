"""Traceability checks for KASEVRA V3 adversarial security regressions."""

import ast
from pathlib import Path

import pytest

CASES = (
    (
        "modified evidence",
        "tests/unit/test_verification_v3.py",
        "test_v3_collection_verification_detects_evidence_tampering",
    ),
    (
        "modified manifest",
        "tests/unit/test_manifest_v3.py",
        "test_v3_manifest_detects_tampering",
    ),
    (
        "invalid signature record",
        "tests/unit/test_key_management_v3.py",
        "test_signature_rejects_wrong_key_id_and_malformed_record",
    ),
    (
        "missing evidence",
        "tests/unit/test_baseline_v3.py",
        "test_v3_baseline_detects_missing_evidence",
    ),
    (
        "broken custody event integrity",
        "tests/unit/test_custody_v3.py",
        "test_detects_modified_event",
    ),
    (
        "invalid custody sequence",
        "tests/unit/test_custody_v3.py",
        "test_rejects_invalid_sequence_and_manifest_digest",
    ),
    (
        "symlinked manifest",
        "tests/unit/test_signing_security_regressions.py",
        "test_rejects_symlinked_manifest",
    ),
    (
        "Windows directory junction",
        "tests/unit/test_signing_security_regressions.py",
        "test_rejects_windows_directory_junction",
    ),
    (
        "malformed or incomplete JSONL",
        "tests/unit/test_custody_v3.py",
        "test_rejects_incomplete_line_and_duplicate_json_keys",
    ),
    (
        "duplicate JSON keys in manifest",
        "tests/unit/test_manifest_v3.py",
        "test_v3_manifest_rejects_duplicate_json_keys",
    ),
    (
        "oversized signature input",
        "tests/unit/test_signing_security_regressions.py",
        "test_rejects_oversized_signature_file",
    ),
    (
        "manifest symlink replacement race",
        "tests/unit/test_signing_security_regressions.py",
        "test_rejects_manifest_symlink_swap_before_open",
    ),
    (
        "invalid key material",
        "tests/unit/test_hardening_coverage.py",
        "test_key_loaders_reject_malformed_and_wrong_key_types",
    ),
    (
        "corrupted evidence package",
        "tests/unit/test_packaging_v3.py",
        "test_detects_evidence_tampering",
    ),
    (
        "Merkle inclusion proof verification",
        "tests/unit/test_merkle_v3.py",
        "test_merkle_tree_round_trip_and_inclusion_proof",
    ),
    (
        "tampered Merkle root or digest",
        "tests/unit/test_merkle_v3.py",
        "test_tree_detects_tampered_root_or_digest",
    ),
    (
        "malformed forensic timestamps",
        "tests/unit/test_timeline_v3.py",
        "test_timeline_rejects_invalid_or_non_utc_timestamps",
    ),
    (
        "duplicate evidence identifiers",
        "tests/unit/test_timeline_v3.py",
        "test_timeline_rejects_duplicate_evidence_ids",
    ),
    (
        "unsafe archive traversal",
        "tests/unit/test_packaging_v3.py",
        "test_rejects_traversal_archive_path",
    ),
    (
        "oversized manifest resource limit",
        "tests/unit/test_manifest_v3.py",
        "test_v3_manifest_rejects_oversized_file",
    ),
)


@pytest.mark.parametrize(
    ("scenario", "relative_path", "test_name"),
    CASES,
    ids=[case[0] for case in CASES],
)
def test_adversarial_regression_case_remains_executable(
    scenario: str, relative_path: str, test_name: str
) -> None:
    """Ensure each documented attack scenario retains its executable regression."""
    repository_root = Path(__file__).resolve().parents[2]
    test_path = repository_root / relative_path
    assert test_path.is_file(), f"{scenario}: missing regression file {relative_path}"

    tree = ast.parse(test_path.read_text(encoding="utf-8"))
    function_names = {
        node.name
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    assert test_name in function_names, (
        f"{scenario}: missing executable regression {relative_path}::{test_name}"
    )


def test_adversarial_matrix_contains_twenty_distinct_scenarios() -> None:
    """Prevent accidental loss or duplication of the approved security scenarios."""
    names = [scenario for scenario, _, _ in CASES]
    assert len(CASES) == 20
    assert len(set(names)) == 20
    assert len({(path, name) for _, path, name in CASES}) == 20
