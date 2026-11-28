<!--
  KASEVRA
  Digital Evidence & Integrity Toolkit
  Project documentation: https://github.com/Hritam06/kasevra
-->

<div align="center">
  <h1>KASEVRA</h1>
  <p><strong>Digital Evidence &amp; Integrity Toolkit</strong></p>
  <p><em>Collect with care. Verify with confidence.</em></p>
  <p>
    An offline-first toolkit for evidence acquisition, integrity verification,
    chain-of-custody management, forensic analysis, and reporting.
  </p>
  <p>
    <a href="https://github.com/Hritam06/kasevra/releases/tag/v3.0.0">
      <img src="https://img.shields.io/badge/release-v3.0.0-216e39" alt="KASEVRA V3.0.0 release">
    </a>
    <a href="https://github.com/Hritam06/kasevra/actions/workflows/tests.yml">
      <img src="https://github.com/Hritam06/kasevra/actions/workflows/tests.yml/badge.svg" alt="Tests">
    </a>
    <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB" alt="Python 3.11 or later">
  </p>
  <p>
    <a href="#quick-start">Quick start</a> ·
    <a href="#v1-command-line-interface">V1 CLI</a> ·
    <a href="#v2-programmatic-capabilities">V2 capabilities</a> ·
    <a href="#v3-programmatic-capabilities">V3 capabilities</a> ·
    <a href="#security-model-and-limitations">Security model</a>
  </p>
</div>

---

## Overview

KASEVRA is an offline-first, file-level digital evidence collection and integrity toolkit. It supports selected evidence acquisition, SHA-256 hashing, versioned manifests, independent verification, baseline comparison, chain-of-custody recording, forensic analysis, portable evidence packaging, case management, and structured reporting.

KASEVRA V3.0.0 extends the established V1 command-line workflow and V2 programmatic interfaces with dedicated V3 components for versioned evidence manifests, independent offline verification, forensic baselines, timeline reconstruction, Merkle-tree verification, secure evidence storage, key management, reporting, deterministic packaging, and case management. Existing V2 workflows are retained.

> **Interface note:** The installed command-line interface retains the established V1 command set. V2 and V3 capabilities are exposed through Python modules and APIs; they are not additional CLI subcommands.

> **Scope note:** KASEVRA provides technical evidence-handling and integrity mechanisms. Successful hash or verification checks do not independently establish evidence authenticity, provenance, completeness, or legal admissibility.

## What it provides

- **Evidence acquisition** — selected-file and expanded recursive or multi-source acquisition workflows, with streamed SHA-256 hashing and structured outcomes.
- **Versioned manifests** — retained V2 manifest support and a distinct V3 evidence-manifest schema with canonical digest calculation and collection provenance.
- **Integrity verification** — independent V2 and V3 verification workflows for manifests, collections, and evidence records.
- **Forensic baselines** — reference baselines and comparison workflows, including V3 provenance binding and evidence-state reporting.
- **Chain of custody** — hash-linked V2 and V3 custody records, with V3 sequence, event, case, and manifest consistency checks.
- **Offline verification** — portable, versioned verification reporting designed to run without network access during the verification operation.
- **Timeline reconstruction** — deterministic reconstruction from supported manifest and validated custody records.
- **Merkle verification** — domain-separated evidence leaves, tree construction, and inclusion proofs.
- **Evidence storage and packaging** — protected storage workflows and deterministic ZIP evidence packages with offline verification.
- **Cryptographic key management** — protected local key handling, HMAC-SHA256 operations, and key rotation.
- **Case management** — versioned case records and an append-only JSONL event ledger with hash-chain and checkpoint support.
- **Reporting** — structured JSON and HTML reporting with integrity digests.
- **Offline-first operation** — local workflows without a required cloud service dependency.

## Quick start

### Requirements

- Python **3.11 or later**
- macOS, Windows, or Linux

### Install from source

```bash
git clone https://github.com/Hritam06/kasevra.git
cd kasevra

python -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

On Windows PowerShell, activate the environment with:

```powershell
.venv\Scripts\Activate.ps1
```

Confirm the command is available:

```bash
kasevra --help
kasevra --version
```

## V1 command-line interface

The currently exposed CLI commands are:

| Command | Purpose |
|---|---|
| `kasevra doctor` | Check the local environment and runtime. |
| `kasevra collect SOURCE DESTINATION` | Copy selected files and write a SHA-256 manifest. |
| `kasevra baseline MANIFEST OUTPUT` | Create a reference baseline. |
| `kasevra analyze BASELINE MANIFEST` | Compare manifest records with a baseline. |
| `kasevra verify COLLECTION` | Verify collected files against the SHA-256 manifest. |
| `kasevra report COLLECTION --format json --output REPORT.json` | Generate a JSON report. |
| `kasevra report COLLECTION --format html --output REPORT.html` | Generate an HTML report. |
| `kasevra dashboard` | Preview the terminal UI using sample data. |

Show available options:

```bash
kasevra --help
kasevra collect --help
kasevra report --help
```

## V2 programmatic capabilities

The V2 implementation remains available through Python modules, not additional CLI subcommands.

| Capability | Module | Main interfaces |
|---|---|---|
| Acquisition | `kasevra.collectors.acquisition` | `acquire_files` |
| Manifest schema | `kasevra.schemas.manifest_v2` | `CaseRecord`, `EvidenceRecord`, `CollectionRecord`, `ManifestV2`, `create_manifest` |
| Manifest I/O | `kasevra.integrity.manifest` | `serialize_manifest`, `write_manifest`, `load_manifest` |
| Verification | `kasevra.integrity.verification` | `verify_v2_collection` |
| Baseline comparison | `kasevra.integrity.comparison` | `create_v2_baseline`, `compare_v2_baseline` |
| Key management | `kasevra.crypto.keys` | `generate_keypair`, `load_private_key`, `load_public_key` |
| Detached signatures | `kasevra.crypto.signing` | `sign_manifest`, `verify_signature` |
| Custody events | `kasevra.custody.events` | `CustodyEvent`, `create_event` |
| Custody chain | `kasevra.custody.chain` | `append_event`, `validate_chain` |
| JSON reporting | `kasevra.reporting.json_report` | `build_v2_report`, `serialize_v2_report`, `write_v2_json_report` |
| HTML reporting | `kasevra.reporting.html_report` | `render_v2_html_report`, `write_v2_html_report` |

See the [V2 Guide](docs/V2_GUIDE.md) for the V2 data model, API responsibilities, workflow notes, and migration considerations.

## V3 programmatic capabilities

V3 components are independently implemented Python modules. Their availability does not imply that they are exposed through new CLI commands.

| Capability | Module |
|---|---|
| V3 manifest schema | `kasevra.schemas.manifest_v3` |
| V3 manifest operations | `kasevra.integrity.manifest_v3` |
| V3 integrity verification | `kasevra.integrity.verification_v3` |
| Custody events and chain | `kasevra.custody.events_v3`, `kasevra.custody.chain_v3` |
| Independent offline verification | `kasevra.integrity.offline` |
| Baseline management | `kasevra.integrity.baseline_v3` |
| Timeline reconstruction | `kasevra.integrity.timeline_v3` |
| Merkle verification | `kasevra.integrity.merkle_v3` |
| Evidence storage | `kasevra.collectors.storage_v3` |
| Key management | `kasevra.integrity.key_management_v3` |
| Forensic reporting | `kasevra.reporting.report_v3` |
| Evidence packaging | `kasevra.collectors.packaging_v3` |
| Case management | `kasevra.cases.case_management_v3` |

See the [V3.0.0 Technical Documentation](docs/KASEVRA_V3.0.0.md) for component responsibilities, data formats, verification behavior, security considerations, and the complete module reference.

## Manifest and integrity model

V2 and V3 use distinct, versioned manifest formats. The V3 format identifier is `kasevra-evidence-manifest-v3`, with schema version `3.0.0`. V3 manifest data includes canonical digest calculation and provenance linking to the parent V2 collection manifest.

The V3 manifest explicitly records an unsigned signature state. A manifest digest supports integrity checking of manifest content; it is not a digital signature and does not establish examiner identity.

V3 verification validates the V3 manifest and its associated V2 collection and evidence records. A successful result describes the checks performed against the supplied inputs at verification time. It is not a guarantee that the original acquisition environment was trustworthy.

## Cryptography, custody, and verification limitations

V3 key management supports HMAC-SHA256 using a shared secret. Anyone possessing that secret can generate valid HMAC values. HMAC is not an asymmetric digital signature and does not provide non-repudiation. This key-management functionality does not change the explicitly unsigned state of a newly generated V3 manifest.

V2 detached Ed25519 signatures cover exact manifest bytes. Keep private keys separate from evidence packages and establish trust in public keys independently.

V2 and V3 custody records use hash links to make changes to recorded events detectable. This is tamper-evident logging, not tamper-proof storage. A hash chain does not independently establish operator identity or the truth of an event description.

Merkle inclusion proofs establish membership relative to the supplied tree root; they do not independently establish the authenticity of that root. Baseline reliability likewise depends on the provenance and protection of the baseline.

## Reports and evidence packages

V3 reporting produces structured, versioned output with case and collection provenance and a deterministic integrity digest. JSON export and HTML rendering are supported. A report digest supports integrity checking of report content; it does not authenticate the examiner or underlying evidence.

V3 packaging creates deterministic ZIP evidence packages with a versioned package manifest and per-file SHA-256 information. Package verification can be performed offline without extracting the archive. Archive path validation, duplicate-entry checks, bounded resource handling, and protected output creation are part of the package safeguards.

Review verification outputs, included report sections, and stated limitations before relying on them.

## Development and tests

Install development dependencies and run:

```bash
python -m pytest -q
python -m ruff check .
python -m ruff format --check .
python -m build
```

The V3 technical documentation describes focused component tests and a 20-scenario adversarial security regression traceability matrix. Run the test suite and other validation checks on the target platform before relying on a local build. Platform-specific skipped tests must not be interpreted as successful execution on a different platform.

## Security model and limitations

KASEVRA is an offline-first, file-level evidence toolkit, not a complete forensic suite.

- **Hash consistency:** a matching hash means checked bytes match the supplied reference. It does not prove origin, authenticity, or provenance.
- **Acquisition boundaries:** use explicitly selected source locations and preserve original evidence. Platform-specific filesystem behavior and parent-directory race conditions cannot all be eliminated.
- **Baseline trust:** protect baseline files independently from evidence collections.
- **Signature trust:** a valid Ed25519 signature establishes consistency with a signing key; trust in the key and its custodian is a separate decision.
- **HMAC trust:** HMAC uses a shared secret and does not provide asymmetric signatures or non-repudiation.
- **Custody log trust:** hash-linked events are tamper-evident, not tamper-proof.
- **Merkle root trust:** an inclusion proof is relative to the supplied root and does not authenticate that root.
- **Forensic scope:** KASEVRA does not perform full disk imaging, memory acquisition, packet capture, or a complete forensic examination.
- **Legal conclusions:** no feature guarantees legal admissibility or evidentiary authenticity.

Treat evidence, manifests, baselines, signatures, keys, custody logs, packages, and reports as potentially untrusted input. Preserve original evidence and maintain independent records and access controls where required.

## Documentation

- [V3.0.0 Technical Documentation](docs/KASEVRA_V3.0.0.md)
- [V3.0.0 Release Notes](docs/releases/KASEVRA_V3.0.0.md)
- [V2 Guide](docs/V2_GUIDE.md)
- [Changelog](CHANGELOG.md)
- [Security Policy](SECURITY.md)
- [MIT License](LICENSE)

## License

KASEVRA is distributed under the terms described in the [MIT License](LICENSE).
