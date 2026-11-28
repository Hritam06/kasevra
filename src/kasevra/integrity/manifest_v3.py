"""Canonical V3 manifest creation, persistence and verification."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

from kasevra.integrity.canonical import canonical_json_bytes, manifest_sha256
from kasevra.schemas.manifest_v2 import FORMAT as V2_FORMAT
from kasevra.schemas.manifest_v3 import (
    FORMAT,
    MAX_MANIFEST_BYTES,
    SCHEMA_VERSION,
    ManifestV3Error,
    validate_manifest_v3,
)


def build_manifest_v3(v2_manifest: dict[str, Any]) -> dict[str, Any]:
    """Wrap a validated V2 manifest in a digest-protected V3 envelope."""
    if not isinstance(v2_manifest, dict):
        raise ManifestV3Error("V2 manifest must be an object")
    if v2_manifest.get("format") != V2_FORMAT:
        raise ManifestV3Error("Unsupported V2 manifest format")

    parent_digest = v2_manifest.get("manifest_digest")
    if (
        not isinstance(parent_digest, str)
        or manifest_sha256(v2_manifest) != parent_digest
    ):
        raise ManifestV3Error("V2 manifest digest verification failed")

    value = {
        "format": FORMAT,
        "schema_version": SCHEMA_VERSION,
        "v2_manifest": v2_manifest,
        "v2_manifest_digest": parent_digest,
        "integrity": {
            "hash_algorithm": "SHA-256",
            "canonicalization": "KASEVRA-C14N-1",
        },
        "signature": {
            "status": "unsigned",
            "algorithm": None,
            "key_id": None,
        },
    }
    value["manifest_digest"] = manifest_sha256(value)
    return validate_manifest_v3(value)


def write_manifest_v3(
    path: str | os.PathLike[str],
    v2_manifest: dict[str, Any],
) -> dict[str, Any]:
    """Persist a V3 manifest without overwriting an existing path."""
    value = build_manifest_v3(v2_manifest)
    payload = canonical_json_bytes(value) + b"\n"
    if len(payload) > MAX_MANIFEST_BYTES:
        raise ManifestV3Error("V3 manifest exceeds the configured size limit")

    target = Path(path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(target, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            descriptor = -1
            view = memoryview(payload)
            while view:
                written = stream.write(view)
                if written is None or written <= 0:
                    raise OSError("Incomplete V3 manifest write")
                view = view[written:]
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        if descriptor >= 0:
            os.close(descriptor)
        target.unlink(missing_ok=True)
        raise
    return value


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ManifestV3Error(f"Duplicate JSON object key: {key}")
        result[key] = value
    return result


def load_manifest_v3(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Read a bounded regular manifest without following a symbolic link."""
    target = Path(path)
    if target.is_symlink():
        raise ManifestV3Error("Symbolic-link manifests are not permitted")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(target, flags)
    except OSError as exc:
        raise ManifestV3Error(f"Could not safely open V3 manifest: {exc}") from exc

    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise ManifestV3Error("V3 manifest must be a regular file")
        if metadata.st_size > MAX_MANIFEST_BYTES:
            raise ManifestV3Error("V3 manifest exceeds the configured size limit")

        chunks = []
        total = 0
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            while True:
                chunk = stream.read(min(65536, MAX_MANIFEST_BYTES + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > MAX_MANIFEST_BYTES:
                    raise ManifestV3Error(
                        "V3 manifest exceeds the configured size limit"
                    )
        raw = b"".join(chunks)
    finally:
        if descriptor >= 0:
            os.close(descriptor)

    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=lambda item: (_ for _ in ()).throw(
                ManifestV3Error(f"Invalid JSON constant: {item}")
            ),
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ManifestV3Error(f"Invalid V3 manifest JSON: {exc}") from exc

    return validate_manifest_v3(value)
