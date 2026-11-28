"""Backward-compatibility regression checks for KASEVRA V3."""

from dataclasses import is_dataclass
from importlib import import_module

from typer.testing import CliRunner

from kasevra.cli import app
from kasevra.schemas.manifest_v2 import (
    CaseRecord,
    CollectionRecord,
    EvidenceRecord,
    ManifestV2,
    create_manifest,
)


def test_v2_manifest_public_schema_remains_importable() -> None:
    """Preserve the original V2 manifest public schema and constructor API."""
    assert all(
        is_dataclass(item)
        for item in (CaseRecord, EvidenceRecord, CollectionRecord, ManifestV2)
    )
    assert callable(create_manifest)


def test_legacy_cli_commands_remain_available() -> None:
    """Ensure V3 development does not remove established CLI commands."""
    result = CliRunner().invoke(app, ["--help"])
    assert result.exit_code == 0, result.output
    for command in (
        "doctor",
        "collect",
        "baseline",
        "analyze",
        "verify",
        "report",
        "dashboard",
    ):
        assert command in result.output


def test_legacy_cli_workflow_modules_remain_importable() -> None:
    """Preserve the modules backing the established V2 CLI workflow."""
    expected = {
        "kasevra.collectors.filesystem": "collect_files",
        "kasevra.commands.analyze": "analyze_collection",
        "kasevra.commands.baseline": "create_baseline",
        "kasevra.commands.doctor": "run_doctor",
        "kasevra.commands.report": "generate_report",
        "kasevra.commands.verify": "verify_collection",
    }
    for module_name, symbol_name in expected.items():
        module = import_module(module_name)
        assert callable(getattr(module, symbol_name, None)), (
            f"Legacy API missing: {module_name}.{symbol_name}"
        )


def test_v2_regression_suites_remain_in_repository() -> None:
    """Ensure core V2 regression suites remain part of the project test suite."""
    root = __import__("pathlib").Path(__file__).resolve().parents[2]
    expected = (
        "test_acquisition_v2.py",
        "test_manifest_v2.py",
        "test_verification_v2.py",
        "test_comparison_v2.py",
        "test_custody_v2.py",
        "test_signing_v2.py",
        "test_reporting_v2.py",
    )
    for filename in expected:
        assert (root / "tests" / "unit" / filename).is_file(), (
            f"Missing V2 regression suite: {filename}"
        )
