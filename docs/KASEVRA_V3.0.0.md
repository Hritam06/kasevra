# KASEVRA V3.0.0: Technical Documentation

## 1. Overview

KASEVRA V3.0.0 extends the Digital Evidence Toolkit with a set of versioned forensic evidence-management, integrity, verification, custody, reporting, and portability capabilities. The V3 implementation is designed to coexist with the existing V2 workflows and data structures.

The V3 modules are independently implemented components. Their existence does not imply that every V3 capability is exposed as a command in the legacy command-line interface.

## 2. Compatibility and versioning

- Existing V2 manifest structures and workflows are retained.
- V3 manifest data uses a distinct versioned schema.
- V2 verification remains available independently of V3 verification.
- V3 verification checks the V3 manifest and its V2 collection relationship.
- Existing CLI commands remain available: `doctor`, `collect`, `baseline`, `analyze`, `verify`, `report`, and `dashboard`.
- V3 functionality is implemented in dedicated modules rather than silently changing the V2 data format.

The package metadata version is managed separately from the internal V3 schema version and is updated as part of the release process.

## 3. Evidence acquisition

`src/kasevra/collectors/acquisition.py`

The acquisition framework extends evidence collection to support recursive and multi-source acquisition. Collection records preserve evidence metadata used by subsequent manifest and integrity operations.

Evidence acquisition should be performed against explicitly selected source locations. Operators should preserve original evidence and work with collected copies.

## 4. Versioned evidence manifests

`src/kasevra/schemas/manifest_v3.py`

`src/kasevra/integrity/manifest_v3.py`

The V3 manifest uses the format identifier `kasevra-evidence-manifest-v3` and schema version `3.0.0`.

The manifest provides versioned evidence records, canonical digest calculation, and provenance linking to the parent V2 collection manifest. Persistence is bounded and designed to avoid overwriting an existing manifest.

The V3 manifest records an explicit unsigned signature state. A manifest digest provides integrity checking; it must not be described as a digital signature or proof of examiner identity.

## 5. Integrity verification

`src/kasevra/integrity/verification_v3.py`

V3 verification validates the V3 manifest and checks the associated V2 collection and evidence records. Verification results distinguish the V3 manifest status from the V2 collection and evidence verification results.

A successful verification is evidence that the checked data matched the verification rules and inputs at the time of checking. It is not a guarantee that the original acquisition environment was trustworthy.

## 6. Chain of custody

`src/kasevra/custody/events_v3.py`

`src/kasevra/custody/chain_v3.py`

The V3 custody implementation provides manifest-bound custody events with sequence numbers, unique event identifiers, case and manifest consistency checks, and a cryptographic hash chain.

Custody records are intended to be append-only. The hash chain supports detection of changes to recorded events; it does not independently establish that the person entering an event was correctly identified or that the event description is truthful.

The existing V2 custody implementation is retained.

## 7. Independent offline verification

`src/kasevra/integrity/offline.py`

The offline verification interface produces a portable, versioned verification report using the format identifier `kasevra-offline-verification-report-v1`. The report identifies its verification mode as offline and records that network access was not used by that verification operation.

Report persistence uses bounded output and protected file-creation behavior. Offline verification should be performed on a trusted system using the evidence and manifests supplied for examination.

## 8. Forensic baselines

`src/kasevra/integrity/baseline_v3.py`

V3 baselines are bound to the source manifest digest, parent collection provenance, and case identifier. Baseline comparison independently checks evidence files and reports conditions including modified, missing, added, removed, unexpected, and error states.

A baseline is a comparison reference. Its reliability depends on the provenance and protection of the baseline when it was created and stored.

## 9. Evidence timeline reconstruction

`src/kasevra/integrity/timeline_v3.py`

The timeline implementation reconstructs events from supported manifest and custody records. Custody events are included only after the relevant custody chain and case/manifest relationship have been validated.

Timeline ordering is deterministic. It uses recorded event and acquisition times rather than filesystem modification times as a substitute for forensic chronology. Timestamp provenance and interpretation limitations should be considered when reviewing a timeline.

## 10. Merkle-tree evidence verification

`src/kasevra/integrity/merkle_v3.py`

The Merkle implementation creates deterministic, domain-separated evidence leaves and parent hashes. The resulting tree is associated with the V3 and V2 manifest digests and the case identifier.

Evidence files are independently checked against recorded size and SHA-256 information. Inclusion proofs can be checked for individual evidence entries. A valid inclusion proof establishes membership relative to the supplied tree root; it does not by itself establish the authenticity of that root.

## 11. Secure evidence storage

`src/kasevra/collectors/storage_v3.py`

The storage component supports explicit evidence file and directory selection, protected destination creation, streaming SHA-256 calculation, and a storage manifest containing relative paths, sizes, and hashes.

Storage verification can identify modified, missing, and unexpected files. The component is designed to avoid modifying source evidence and to reject unsafe destination and file conditions. Operators must still protect the destination volume and its access controls.

## 12. Cryptographic key management

`src/kasevra/integrity/key_management_v3.py`

The key-management component supports 256-bit key generation, protected local key storage, key loading and validation, HMAC-SHA256 signing and verification, and key rotation while retaining older keys for verification.

HMAC uses a shared secret. Anyone who possesses the secret can generate valid HMAC values. HMAC is not an asymmetric digital signature and does not provide non-repudiation. Protect keys separately from the evidence and verification outputs they protect.

The presence of key-management functionality does not change the explicit unsigned state of a newly generated V3 manifest.

## 13. Forensic reporting

`src/kasevra/reporting/report_v3.py`

The V3 reporting framework creates structured, versioned reports with case and collection provenance, report sections, and a deterministic integrity digest. It supports JSON export and HTML rendering that escapes untrusted content.

A report digest supports integrity checking of the report content. It does not independently authenticate the examiner or the underlying evidence.

## 14. Evidence packaging and portability

`src/kasevra/collectors/packaging_v3.py`

The packaging component creates deterministic ZIP evidence packages with a versioned package manifest and per-file SHA-256 information. Package verification can be performed offline without extracting the archive.

Archive path validation, duplicate-entry checks, bounded resource handling, and protected output creation are part of the package-handling safeguards. Verification should be performed before relying on packaged evidence.

## 15. Forensic case management

`src/kasevra/cases/case_management_v3.py`

The case-management component provides versioned case records, case identifiers, examiner and case metadata, and a lifecycle of `OPEN`, `IN_PROGRESS`, and `CLOSED`.

Case history is maintained in an append-only JSONL event ledger with a hash chain and a separate checkpoint for detecting event-history truncation. Supported event types include case creation, status changes, evidence-manifest links, and notes.

A hash chain detects certain forms of alteration; it does not establish the truth of the recorded case information.

## 16. Security testing and validation

The V3 test suite includes focused tests for the V3 components and a 20-scenario adversarial security regression traceability matrix. The matrix covers evidence and manifest modification, invalid signature records, missing evidence, custody integrity and sequencing, symlink conditions, malformed JSONL, duplicate JSON keys, oversized inputs, key material, package corruption, Merkle proofs and roots, timestamps, duplicate evidence identifiers, archive traversal, and resource limits.

The full test suite should be run before release. Static analysis, formatting checks, Python compilation, and wheel/source-distribution builds are additional validation activities.

Platform-specific tests must be interpreted in the context of the platform on which they ran. In particular, a Windows directory-junction test skipped on macOS is not evidence of a successful Windows execution.

## 17. Operational security considerations

- Preserve original evidence and document acquisition decisions.
- Protect evidence, manifests, baselines, custody ledgers, reports, and cryptographic keys with appropriate access controls.
- Keep key material separate from the data whose integrity it is intended to protect.
- Verify manifests, evidence, custody records, baselines, and packages before relying on them.
- Retain provenance and verification outputs with the case record.
- Treat timestamps according to their documented source and limitations.
- Do not interpret a hash, digest, HMAC, Merkle proof, or hash chain as proof of facts that it does not establish.
- Perform independent review of critical forensic conclusions.

## 18. V2 and V3 module reference

| Capability | V3 module |
|---|---|
| Evidence acquisition | `kasevra.collectors.acquisition` |
| V3 manifest schema | `kasevra.schemas.manifest_v3` |
| V3 manifest operations | `kasevra.integrity.manifest_v3` |
| V3 integrity verification | `kasevra.integrity.verification_v3` |
| Custody events | `kasevra.custody.events_v3` |
| Custody chain | `kasevra.custody.chain_v3` |
| Offline verification | `kasevra.integrity.offline` |
| Baseline management | `kasevra.integrity.baseline_v3` |
| Timeline reconstruction | `kasevra.integrity.timeline_v3` |
| Merkle verification | `kasevra.integrity.merkle_v3` |
| Evidence storage | `kasevra.collectors.storage_v3` |
| Key management | `kasevra.integrity.key_management_v3` |
| Forensic reporting | `kasevra.reporting.report_v3` |
| Evidence packaging | `kasevra.collectors.packaging_v3` |
| Case management | `kasevra.cases.case_management_v3` |

