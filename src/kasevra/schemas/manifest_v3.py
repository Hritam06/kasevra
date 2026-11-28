"""Validated schema constants for KASEVRA V3 evidence manifests."""

from __future__ import annotations

import re
from typing import Any

FORMAT = "kasevra-evidence-manifest-v3"
SCHEMA_VERSION = "3.0.0"
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


class ManifestV3Error(ValueError):
    """Raised when a V3 evidence manifest is invalid."""


def validate_manifest_v3(value: Any) -> dict[str, Any]:
    """Validate the V3 envelope, embedded V2 manifest and V3 digest."""
    from kasevra.integrity.canonical import manifest_sha256
    from kasevra.schemas.manifest_v2 import FORMAT as V2_FORMAT
    from kasevra.schemas.manifest_v2 import SCHEMA_VERSION as V2_SCHEMA_VERSION

    if not isinstance(value, dict):
        raise ManifestV3Error("Manifest must be a JSON object")

    required = {
        "format",
        "schema_version",
        "v2_manifest",
        "v2_manifest_digest",
        "integrity",
        "signature",
        "manifest_digest",
    }
    if set(value) != required:
        raise ManifestV3Error("V3 manifest has missing or unexpected fields")

    if value["format"] != FORMAT:
        raise ManifestV3Error("Unsupported V3 manifest format")
    if value["schema_version"] != SCHEMA_VERSION:
        raise ManifestV3Error("Unsupported V3 schema version")

    embedded = value["v2_manifest"]
    if not isinstance(embedded, dict):
        raise ManifestV3Error("Embedded V2 manifest must be an object")
    if embedded.get("format") != V2_FORMAT:
        raise ManifestV3Error("Embedded manifest is not a supported V2 manifest")
    if embedded.get("schema_version") != V2_SCHEMA_VERSION:
        raise ManifestV3Error("Embedded V2 schema version is unsupported")

    parent_digest = value["v2_manifest_digest"]
    if not isinstance(parent_digest, str) or not SHA256_PATTERN.fullmatch(
        parent_digest
    ):
        raise ManifestV3Error("Invalid V2 parent digest")
    if embedded.get("manifest_digest") != parent_digest:
        raise ManifestV3Error("V2 parent digest does not match embedded manifest")
    if manifest_sha256(embedded) != parent_digest:
        raise ManifestV3Error("Embedded V2 manifest digest verification failed")

    expected_integrity = {
        "hash_algorithm": "SHA-256",
        "canonicalization": "KASEVRA-C14N-1",
    }
    if value["integrity"] != expected_integrity:
        raise ManifestV3Error("Unsupported V3 integrity parameters")

    expected_signature = {
        "status": "unsigned",
        "algorithm": None,
        "key_id": None,
    }
    if value["signature"] != expected_signature:
        raise ManifestV3Error("Unsupported V3 signature declaration")

    digest = value["manifest_digest"]
    if not isinstance(digest, str) or not SHA256_PATTERN.fullmatch(digest):
        raise ManifestV3Error("Invalid V3 manifest digest")
    if manifest_sha256(value) != digest:
        raise ManifestV3Error("V3 manifest digest verification failed")

    return value
