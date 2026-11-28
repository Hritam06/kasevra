"""Safe, streaming V3 digital evidence acquisition."""

from __future__ import annotations

import hashlib
import json
import mimetypes
import os
import re
import stat
from collections.abc import Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from kasevra.core.identifiers import new_id
from kasevra.core.timestamps import format_utc
from kasevra.integrity.hashing import DEFAULT_CHUNK_SIZE
from kasevra.integrity.manifest_v3 import write_manifest_v3
from kasevra.schemas.manifest_v2 import (
    CaseRecord,
    EvidenceRecord,
    create_manifest,
)


class AcquisitionError(Exception):
    """Raised when acquisition cannot safely initialize or finalize."""


def _safe_source_file(path: Path) -> os.stat_result:
    """Return metadata for a regular, non-symlink source file."""
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        raise AcquisitionError("Symbolic links are not followed")
    if not stat.S_ISREG(info.st_mode):
        raise AcquisitionError("Source is not a regular file")
    return info


def _same_source(before: os.stat_result, after: os.stat_result) -> bool:
    """Detect common source changes during acquisition."""
    same_identity = (
        not before.st_ino or not after.st_ino or before.st_ino == after.st_ino
    )
    same_change_time = os.name != "posix" or before.st_ctime_ns == after.st_ctime_ns
    return (
        before.st_dev == after.st_dev
        and same_identity
        and before.st_size == after.st_size
        and before.st_mtime_ns == after.st_mtime_ns
        and same_change_time
    )


def _filesystem_metadata(info: os.stat_result) -> dict[str, int | None]:
    """Capture observed filesystem metadata without asserting authenticity."""
    return {
        "size_bytes": info.st_size,
        "mode": stat.S_IMODE(info.st_mode),
        "device": info.st_dev,
        "inode": info.st_ino,
        "uid": getattr(info, "st_uid", None),
        "gid": getattr(info, "st_gid", None),
        "atime_ns": info.st_atime_ns,
        "mtime_ns": info.st_mtime_ns,
        "ctime_ns": info.st_ctime_ns,
    }


def _source_label(path: Path) -> str:
    """Create a portable namespace component for a source."""
    name = path.name or "root"
    label = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip(".-_")
    return (label or "root")[:48]


def _metadata(
    *,
    source_root: Path,
    candidate: Path,
    source_kind: str,
    root_info: os.stat_result,
    file_info: os.stat_result | None = None,
) -> dict[str, Any]:
    """Describe acquisition provenance and observed filesystem metadata."""
    if file_info is None:
        try:
            file_info = candidate.lstat()
        except OSError:
            file_info = None

    return {
        "source_path": str(candidate),
        "source_root": str(source_root),
        "source_kind": source_kind,
        "source_relative_path": (
            candidate.name
            if source_kind == "file"
            else candidate.relative_to(source_root).as_posix()
        ),
        "filesystem_metadata": (
            _filesystem_metadata(file_info) if file_info is not None else None
        ),
        "source_root_metadata": _filesystem_metadata(root_info),
        "metadata_interpretation": (
            "Observed filesystem metadata; not independently authenticated."
        ),
        "file_type": {
            "extension": candidate.suffix.lower(),
            "media_type_guess": mimetypes.guess_type(candidate.name, strict=False)[0],
            "media_type_is_verified": False,
        },
        "acquisition": {
            "method": "streamed-file-copy",
            "hash_algorithm": "SHA-256",
            "chunk_size_bytes": DEFAULT_CHUNK_SIZE,
            "source_open_mode": "read-only",
        },
    }


def _walk_candidates(
    root: Path,
    walk_errors: list[OSError],
):
    """Yield files without following directory symlinks."""
    if root.is_file():
        yield root
        return

    def onerror(error: OSError) -> None:
        walk_errors.append(error)

    for current, directory_names, file_names in os.walk(
        root,
        topdown=True,
        followlinks=False,
        onerror=onerror,
    ):
        current_path = Path(current)
        directory_names.sort()
        file_names.sort()

        symlink_directories = []
        retained_directories = []

        for name in directory_names:
            child = current_path / name
            if child.is_symlink():
                symlink_directories.append(name)
            else:
                retained_directories.append(name)

        directory_names[:] = retained_directories

        for name in symlink_directories:
            yield current_path / name

        for name in file_names:
            yield current_path / name


def _normalize_sources(
    source: str | os.PathLike[str] | Sequence[str | os.PathLike[str]],
) -> list[Path]:
    """Normalize one or more explicitly supplied source paths."""
    if isinstance(source, (str, os.PathLike)):
        values = [source]
    elif isinstance(source, Sequence):
        values = list(source)
    else:
        raise AcquisitionError("Source must be a path or a sequence of paths")

    if not values:
        raise AcquisitionError("At least one acquisition source is required")

    paths = [Path(os.path.abspath(Path(value).expanduser())) for value in values]

    if len({str(path) for path in paths}) != len(paths):
        raise AcquisitionError("Duplicate source paths are not permitted")

    return paths


def acquire_files(
    source: str | os.PathLike[str] | Sequence[str | os.PathLike[str]],
    destination: str | Path,
    *,
    case_name: str = "Evidence Collection",
    operator: str = "unspecified",
    source_description: str = "",
    max_file_bytes: int | None = None,
    tool_version: str = "3.0.0-dev",
) -> dict[str, Any]:
    """Acquire one or more files/directories into a new evidence collection.

    Directory sources are traversed recursively without following symlinks.
    Multiple sources receive separate namespaces to prevent path collisions.
    File contents are copied as bytes using bounded-memory streaming.

    Original sources are opened read-only. SHA-256 records the acquired bytes;
    it does not independently establish authenticity or provenance. Filesystem
    metadata is observational and is not represented as authenticated fact.
    This function does not perform bit-for-bit disk imaging.
    """
    if max_file_bytes is not None and (
        not isinstance(max_file_bytes, int)
        or isinstance(max_file_bytes, bool)
        or max_file_bytes < 1
    ):
        raise ValueError("max_file_bytes must be a positive integer or None")

    source_paths = _normalize_sources(source)
    destination_path = Path(os.path.abspath(Path(destination).expanduser()))

    if destination_path.exists() or destination_path.is_symlink():
        raise AcquisitionError("Destination already exists")

    roots: list[tuple[Path, str, os.stat_result]] = []

    for source_path in source_paths:
        if source_path.is_symlink():
            raise AcquisitionError("Source path must not be a symbolic link")

        try:
            info = source_path.stat()
        except OSError as exc:
            raise AcquisitionError(
                f"Source path cannot be accessed: {source_path}"
            ) from exc

        if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
            raise AcquisitionError("Source must be a regular file or directory")

        if (
            destination_path == source_path
            or source_path in destination_path.parents
            or (stat.S_ISDIR(info.st_mode) and destination_path in source_path.parents)
        ):
            raise AcquisitionError("Destination must not overlap or contain a source")

        roots.append(
            (
                source_path,
                "file" if stat.S_ISREG(info.st_mode) else "directory",
                info,
            )
        )

    try:
        destination_path.parent.mkdir(parents=True, exist_ok=True)
        destination_path.mkdir()
    except OSError as exc:
        raise AcquisitionError("Could not create destination") from exc

    case = CaseRecord(
        case_id=new_id("case"),
        case_name=case_name,
        created_utc=format_utc(),
        operator_id=operator,
        description=source_description,
    )

    records: list[EvidenceRecord] = []
    acquired_count = 0
    error_count = 0
    warning_count = 0
    multiple_sources = len(roots) > 1

    for source_index, (source_root, source_kind, root_info) in enumerate(
        roots, start=1
    ):
        prefix = (
            PurePosixPath(f"source-{source_index:03d}-{_source_label(source_root)}")
            if multiple_sources
            else PurePosixPath()
        )

        walk_errors: list[OSError] = []

        for candidate in _walk_candidates(source_root, walk_errors):
            target: Path | None = None
            target_created = False

            relative = (
                PurePosixPath(candidate.name)
                if source_kind == "file"
                else PurePosixPath(candidate.relative_to(source_root).as_posix())
            )
            relative = prefix / relative

            observed_metadata = _metadata(
                source_root=source_root,
                candidate=candidate,
                source_kind=source_kind,
                root_info=root_info,
            )

            if relative.name in {
                "manifest.json",
                "manifest-v2.json",
                "manifest-v3.json",
            }:
                warning_count += 1
                records.append(
                    EvidenceRecord(
                        evidence_id=new_id("ev"),
                        file_name=relative.name,
                        relative_path=relative.as_posix(),
                        size_bytes=0,
                        sha256=None,
                        acquired_utc=format_utc(),
                        operator=operator,
                        source_description=source_description,
                        tool_name="KASEVRA",
                        tool_version=tool_version,
                        status="skipped",
                        warnings=("Reserved manifest filename",),
                        metadata=observed_metadata,
                    )
                )
                continue

            try:
                if candidate.is_dir() and not candidate.is_symlink():
                    continue

                before = _safe_source_file(candidate)

                observed_metadata = _metadata(
                    source_root=source_root,
                    candidate=candidate,
                    source_kind=source_kind,
                    root_info=root_info,
                    file_info=before,
                )

                if max_file_bytes is not None and before.st_size > max_file_bytes:
                    raise AcquisitionError("File exceeds configured size limit")

                target = destination_path.joinpath(*relative.parts)
                target.parent.mkdir(parents=True, exist_ok=True)

                digest = hashlib.sha256()
                copied_size = 0
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                source_fd = os.open(candidate, flags)

                try:
                    opened = os.fstat(source_fd)
                    if not stat.S_ISREG(opened.st_mode) or not _same_source(
                        before, opened
                    ):
                        raise AcquisitionError(
                            "Source changed before it could be opened"
                        )

                    output_fd = os.open(
                        target,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                        0o600,
                    )
                    target_created = True

                    try:
                        with os.fdopen(source_fd, "rb", closefd=False) as src:
                            with os.fdopen(output_fd, "wb", closefd=False) as dst:
                                while chunk := src.read(DEFAULT_CHUNK_SIZE):
                                    copied_size += len(chunk)

                                    if (
                                        max_file_bytes is not None
                                        and copied_size > max_file_bytes
                                    ):
                                        raise AcquisitionError(
                                            "File exceeded size limit during copying"
                                        )

                                    digest.update(chunk)
                                    dst.write(chunk)

                                dst.flush()
                                os.fsync(dst.fileno())
                    finally:
                        os.close(output_fd)
                finally:
                    os.close(source_fd)

                after = _safe_source_file(candidate)
                if not _same_source(before, after) or copied_size != before.st_size:
                    raise AcquisitionError("Source changed during acquisition")

                records.append(
                    EvidenceRecord(
                        evidence_id=new_id("ev"),
                        file_name=relative.name,
                        relative_path=relative.as_posix(),
                        size_bytes=copied_size,
                        sha256=digest.hexdigest(),
                        acquired_utc=format_utc(),
                        operator=operator,
                        source_description=source_description,
                        tool_name="KASEVRA",
                        tool_version=tool_version,
                        metadata=observed_metadata,
                    )
                )
                acquired_count += 1

            except (OSError, ValueError, AcquisitionError) as exc:
                error_count += 1

                if target_created and target is not None:
                    try:
                        target.unlink(missing_ok=True)
                    except OSError:
                        pass

                records.append(
                    EvidenceRecord(
                        evidence_id=new_id("ev"),
                        file_name=relative.name,
                        relative_path=relative.as_posix(),
                        size_bytes=0,
                        sha256=None,
                        acquired_utc=format_utc(),
                        operator=operator,
                        source_description=source_description,
                        tool_name="KASEVRA",
                        tool_version=tool_version,
                        status="failed",
                        errors=(f"{type(exc).__name__}: {exc}",),
                        metadata=observed_metadata,
                    )
                )

        for walk_error in walk_errors:
            error_count += 1
            failed_path = (
                Path(walk_error.filename) if walk_error.filename else source_root
            )

            try:
                failed_relative = (
                    PurePosixPath(failed_path.name)
                    if source_kind == "file"
                    else PurePosixPath(failed_path.relative_to(source_root).as_posix())
                )
            except ValueError:
                failed_relative = PurePosixPath("unreadable-source")

            if failed_relative == PurePosixPath("."):
                failed_relative = PurePosixPath("unreadable-source")

            failed_relative = prefix / failed_relative

            records.append(
                EvidenceRecord(
                    evidence_id=new_id("ev"),
                    file_name=failed_relative.name,
                    relative_path=failed_relative.as_posix(),
                    size_bytes=0,
                    sha256=None,
                    acquired_utc=format_utc(),
                    operator=operator,
                    source_description=source_description,
                    tool_name="KASEVRA",
                    tool_version=tool_version,
                    status="failed",
                    errors=(f"FilesystemTraversalError: {walk_error}",),
                    metadata={
                        "source_path": str(failed_path),
                        "source_root": str(source_root),
                        "source_kind": source_kind,
                        "metadata_interpretation": (
                            "Observed filesystem metadata; not independently "
                            "authenticated."
                        ),
                    },
                )
            )

    collection_status = (
        "failed"
        if acquired_count == 0 and error_count
        else "partial"
        if error_count or warning_count
        else "complete"
    )

    manifest = create_manifest(
        case=case,
        evidence=records,
        status=collection_status,
    )

    manifest_path = destination_path / "manifest-v2.json"

    try:
        with manifest_path.open("x", encoding="utf-8") as stream:
            json.dump(
                manifest.to_dict(),
                stream,
                ensure_ascii=False,
                indent=2,
            )
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
    except (OSError, ValueError) as exc:
        raise AcquisitionError("Could not finalize the acquisition manifest") from exc

    manifest_v3_path = destination_path / "manifest-v3.json"
    try:
        manifest_v3 = write_manifest_v3(manifest_v3_path, manifest.to_dict())
    except (OSError, ValueError) as exc:
        raise AcquisitionError(
            "Could not finalize the V3 acquisition manifest"
        ) from exc

    return {
        "case_id": case.case_id,
        "destination": str(destination_path),
        "manifest_path": str(manifest_path),
        "manifest_digest": manifest.manifest_digest,
        "manifest_v3_path": str(manifest_v3_path),
        "manifest_v3_digest": manifest_v3["manifest_digest"],
        "collection_status": collection_status,
        "collected_count": acquired_count,
        "error_count": error_count,
        "warning_count": warning_count,
        "source_count": len(roots),
        "evidence": [record.evidence_id for record in records],
    }


def acquire_sources(
    sources: Sequence[str | os.PathLike[str]],
    destination: str | Path,
    **kwargs: Any,
) -> dict[str, Any]:
    """Explicit multi-source acquisition entry point."""
    if isinstance(sources, (str, os.PathLike)):
        raise AcquisitionError("acquire_sources requires a sequence of source paths")
    return acquire_files(sources, destination, **kwargs)
