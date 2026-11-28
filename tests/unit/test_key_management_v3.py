"""Tests for V3 cryptographic key lifecycle management."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import pytest

from kasevra.integrity.key_management_v3 import (
    ALGORITHM,
    FORMAT,
    KEY_BYTES,
    KeyManagementV3Error,
    generate_hmac_key,
    load_hmac_key,
    rotate_hmac_key,
    sign_bytes,
    verify_bytes,
)


def test_generate_and_load_hmac_key(tmp_path: Path) -> None:
    path = generate_hmac_key(tmp_path / "keys")
    key = load_hmac_key(path)
    assert key["algorithm"] == ALGORITHM
    assert len(key["key_material"]) == KEY_BYTES
    assert len(key["key_id"]) == 64
    assert path.name == f"key-{key['key_id']}.json"


def test_key_file_and_directory_permissions_are_restrictive(tmp_path: Path) -> None:
    directory = tmp_path / "keys"
    path = generate_hmac_key(directory)
    if os.name == "posix":
        assert directory.stat().st_mode & 0o777 == 0o700
        assert path.stat().st_mode & 0o777 == 0o600


def test_generated_keys_are_independent(tmp_path: Path) -> None:
    first = generate_hmac_key(tmp_path / "keys")
    second = generate_hmac_key(tmp_path / "keys")
    assert first != second
    assert load_hmac_key(first)["key_id"] != load_hmac_key(second)["key_id"]


def test_sign_and_verify_bytes(tmp_path: Path) -> None:
    key_path = generate_hmac_key(tmp_path / "keys")
    payload = b"forensic evidence manifest"
    signature = sign_bytes(payload, key_path)
    assert signature["format"] == "kasevra-hmac-signature-v1"
    assert verify_bytes(payload, signature, key_path)


def test_verification_rejects_changed_payload(tmp_path: Path) -> None:
    key_path = generate_hmac_key(tmp_path / "keys")
    signature = sign_bytes(b"original", key_path)
    assert not verify_bytes(b"modified", signature, key_path)


def test_verification_rejects_changed_signature(tmp_path: Path) -> None:
    key_path = generate_hmac_key(tmp_path / "keys")
    signature = sign_bytes(b"payload", key_path)
    signature["signature"] = "0" * 64
    assert not verify_bytes(b"payload", signature, key_path)


def test_rotation_preserves_previous_key_and_signatures(tmp_path: Path) -> None:
    directory = tmp_path / "keys"
    first = generate_hmac_key(directory)
    payload = b"evidence before rotation"
    signature = sign_bytes(payload, first)
    second = rotate_hmac_key(directory)
    assert first.exists()
    assert second.exists()
    assert first != second
    assert verify_bytes(payload, signature, first)
    assert not verify_bytes(payload, signature, second)


def test_key_generation_does_not_overwrite_existing_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "kasevra.integrity.key_management_v3.secrets.token_bytes",
        lambda size: b"x" * size,
    )
    directory = tmp_path / "keys"
    first = generate_hmac_key(directory)
    original = first.read_bytes()
    with pytest.raises(FileExistsError):
        generate_hmac_key(directory)
    assert first.read_bytes() == original


def test_loader_rejects_symlink_key_file(tmp_path: Path) -> None:
    path = generate_hmac_key(tmp_path / "keys")
    link = tmp_path / "key-link.json"
    link.symlink_to(path)
    with pytest.raises(KeyManagementV3Error, match="non-symlink"):
        load_hmac_key(link)


def test_loader_rejects_duplicate_json_keys(tmp_path: Path) -> None:
    path = generate_hmac_key(tmp_path / "keys")
    path.write_text('{"format":"one","format":"two"}', encoding="utf-8")
    with pytest.raises(KeyManagementV3Error, match="Duplicate JSON"):
        load_hmac_key(path)


def test_loader_rejects_tampered_key_material(tmp_path: Path) -> None:
    path = generate_hmac_key(tmp_path / "keys")
    record = json.loads(path.read_text(encoding="utf-8"))
    record["key_material_base64"] = base64.b64encode(b"z" * KEY_BYTES).decode("ascii")
    path.write_text(json.dumps(record), encoding="utf-8")
    if os.name == "posix":
        path.chmod(0o600)
    with pytest.raises(KeyManagementV3Error, match="identifier does not match"):
        load_hmac_key(path)


def test_loader_rejects_exposed_key_permissions(tmp_path: Path) -> None:
    path = generate_hmac_key(tmp_path / "keys")
    if os.name == "posix":
        path.chmod(0o644)
        with pytest.raises(KeyManagementV3Error, match="permissions expose"):
            load_hmac_key(path)


def test_loader_rejects_wrong_filename(tmp_path: Path) -> None:
    path = generate_hmac_key(tmp_path / "keys")
    renamed = path.with_name("renamed-key.json")
    path.rename(renamed)
    with pytest.raises(KeyManagementV3Error, match="filename"):
        load_hmac_key(renamed)


def test_key_directory_rejects_symlink(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    with pytest.raises(KeyManagementV3Error, match="non-symlink"):
        generate_hmac_key(link)


def test_signature_rejects_wrong_key_id_and_malformed_record(tmp_path: Path) -> None:
    key_path = generate_hmac_key(tmp_path / "keys")
    signature = sign_bytes(b"payload", key_path)
    signature["key_id"] = "0" * 64
    assert not verify_bytes(b"payload", signature, key_path)
    assert not verify_bytes(b"payload", {}, key_path)


def test_sign_requires_bytes(tmp_path: Path) -> None:
    key_path = generate_hmac_key(tmp_path / "keys")
    with pytest.raises(TypeError, match="bytes"):
        sign_bytes("not bytes", key_path)  # type: ignore[arg-type]


def test_key_record_contains_versioned_algorithm_metadata(tmp_path: Path) -> None:
    path = generate_hmac_key(tmp_path / "keys")
    record = json.loads(path.read_text(encoding="utf-8"))
    assert record["format"] == FORMAT
    assert record["schema_version"] == "3.0.0"
    assert record["algorithm"] == ALGORITHM
    assert record["key_length_bytes"] == KEY_BYTES
    assert record["created_at"]
