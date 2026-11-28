# KASEVRA V3.0.0

KASEVRA V3 introduces an expanded offline-first digital evidence and forensic integrity framework. It builds on the existing toolkit with advanced evidence acquisition, cryptographically protected and versioned manifests, independent verification, stronger chain-of-custody management, forensic analysis capabilities, secure evidence handling, and structured reporting.

V3 preserves backward compatibility with the existing V2 evidence workflows while extending the toolkit's capabilities for more rigorous digital evidence handling and verification.

## Highlights

- **Advanced Evidence Acquisition:** Expanded evidence acquisition and handling workflows.
- **Versioned Evidence Manifests:** Cryptographically protected, versioned evidence manifest support, including V2 and V3 schemas.
- **Cryptographic Integrity Verification:** Advanced integrity verification and validation workflows.
- **Chain-of-Custody Management:** Structured custody records and validation for evidence lifecycle traceability.
- **Independent Offline Verification:** Offline verification capabilities designed to operate independently of the original acquisition environment.
- **Forensic Baseline Management:** Creation and comparison of forensic baselines.
- **Evidence Timeline Reconstruction:** Timeline-oriented reconstruction of evidence events.
- **Merkle-Tree Verification:** Merkle-tree-based integrity verification for evidence collections.
- **Secure Evidence Storage:** Improved evidence storage and handling workflows.
- **Cryptographic Key Management:** Dedicated key-management capabilities supporting protected evidence workflows.
- **Forensic Reporting:** Expanded forensic reporting framework.
- **Evidence Packaging and Portability:** Secure evidence packaging for portable handling and verification.
- **Forensic Case Management:** Structured case management and evidence ledger workflows.
- **Adversarial Security Testing:** Expanded security testing covering the V3 implementation.
- **Backward Compatibility:** Migration and compatibility considerations for existing V2 workflows.
- **Documentation and Release Engineering:** Expanded technical documentation, release checks, and distribution packaging.

## Validation

- Original V3.0.0 release tag verified against its published GitHub tag.
- Latest `main` branch validation: 336 tests passed; 1 platform-specific test skipped on macOS.
- Ruff lint checks passed.
- Ruff formatting checks passed.
- Python compilation checks passed.
- GitHub Actions: all 12 jobs passed across macOS, Ubuntu, and Windows, using Python 3.11, 3.12, 3.13, and 3.14.
- Wheel and source distribution successfully built from the validated latest `main` branch.
- Distribution metadata and required V2/V3 package modules verified.
- Isolated wheel installation completed successfully.
- Installed package version verified as 3.0.0.
- V2/V3 module imports and installed command-line interface startup verified.

**Validation scope:** The 336-test result, 12-job CI result, and isolated distribution installation refer to the subsequently maintained and validated `main` branch. They are reported separately from the immutable V3.0.0 release tag and must not be interpreted as tests performed against a different commit under that tag.

## Scope

KASEVRA is an offline-first, file-level digital evidence collection and integrity verification toolkit. It provides technical mechanisms for hashing, manifest validation, evidence comparison, custody recording, and forensic reporting.

Cryptographic integrity and chain-of-custody records do not independently establish the authenticity, provenance, completeness, or legal admissibility of digital evidence. These properties depend on the acquisition process, operating environment, evidence handling procedures, and applicable legal requirements.

## Compatibility

V3 retains V2 manifest support and is designed to preserve existing V2 workflows while introducing the expanded V3 capabilities.

## Release

- Project: KASEVRA - Digital Evidence Toolkit
- Release: V3.0.0
- Git tag: v3.0.0
- Release commit: ffbba8a475994d227c97f5db165a5ed6326cd6d0
- Repository: https://github.com/Hritam06/kasevra
