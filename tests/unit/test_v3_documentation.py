from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCUMENT = ROOT / "docs" / "KASEVRA_V3.0.0.md"

REQUIRED_MODULES = (
    "src/kasevra/collectors/acquisition.py",
    "src/kasevra/schemas/manifest_v3.py",
    "src/kasevra/integrity/manifest_v3.py",
    "src/kasevra/integrity/verification_v3.py",
    "src/kasevra/custody/events_v3.py",
    "src/kasevra/custody/chain_v3.py",
    "src/kasevra/integrity/offline.py",
    "src/kasevra/integrity/baseline_v3.py",
    "src/kasevra/integrity/timeline_v3.py",
    "src/kasevra/integrity/merkle_v3.py",
    "src/kasevra/collectors/storage_v3.py",
    "src/kasevra/integrity/key_management_v3.py",
    "src/kasevra/reporting/report_v3.py",
    "src/kasevra/collectors/packaging_v3.py",
    "src/kasevra/cases/case_management_v3.py",
)

REQUIRED_SECTIONS = (
    "## 1. Overview",
    "## 2. Compatibility and versioning",
    "## 3. Evidence acquisition",
    "## 4. Versioned evidence manifests",
    "## 5. Integrity verification",
    "## 6. Chain of custody",
    "## 7. Independent offline verification",
    "## 8. Forensic baselines",
    "## 9. Evidence timeline reconstruction",
    "## 10. Merkle-tree evidence verification",
    "## 11. Secure evidence storage",
    "## 12. Cryptographic key management",
    "## 13. Forensic reporting",
    "## 14. Evidence packaging and portability",
    "## 15. Forensic case management",
    "## 16. Security testing and validation",
    "## 17. Operational security considerations",
    "## 18. V2 and V3 module reference",
)


def test_v3_documentation_exists_and_has_all_required_sections():
    assert DOCUMENT.is_file()
    content = DOCUMENT.read_text(encoding="utf-8")
    for section in REQUIRED_SECTIONS:
        assert section in content


def test_every_documented_v3_source_module_exists():
    for relative_path in REQUIRED_MODULES:
        assert (ROOT / relative_path).is_file(), relative_path


def test_documentation_covers_compatibility_and_security_boundaries():
    content = DOCUMENT.read_text(encoding="utf-8")
    required_concepts = (
        "V2",
        "V3",
        "HMAC-SHA256",
        "non-repudiation",
        "offline",
        "Merkle",
        "append-only",
        "Windows directory-junction test",
        "20-scenario",
    )
    for concept in required_concepts:
        assert concept in content


def test_legacy_v2_regression_suites_are_retained():
    legacy_tests = (
        "test_acquisition_v2.py",
        "test_comparison_v2.py",
        "test_custody_v2.py",
        "test_manifest_v2.py",
        "test_reporting_v2.py",
        "test_signing_v2.py",
        "test_verification_v2.py",
    )
    for filename in legacy_tests:
        assert (ROOT / "tests" / "unit" / filename).is_file(), filename
