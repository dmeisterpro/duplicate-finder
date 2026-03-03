#!/usr/bin/env python3
"""Lightweight duplicate file and directory scanner.

Features:
- Walk one or more roots
- Group potential duplicates by size then verify via SHA-256 hash
- Optional duplicate-directory detection using file manifests
- Generates a detailed JSON report and a readable text summary
- Provides deletion suggestions (never deletes automatically)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from collections import defaultdict
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Iterable


@dataclass
class FileEntry:
    path: str
    size: int
    mtime: float
    digest: str


@dataclass
class DuplicateGroup:
    digest: str
    total_files: int
    size_each: int
    wasted_bytes: int
    files: list[FileEntry]
    suggested_keep: str
    suggested_delete: list[str]


@dataclass
class DirectoryGroup:
    signature: str
    total_dirs: int
    total_size: int
    files_count: int
    dirs: list[str]


@dataclass
class ScanReport:
    scanned_roots: list[str]
    scanned_files: int
    skipped_files: int
    duplicate_file_groups: list[DuplicateGroup]
    duplicate_directory_groups: list[DirectoryGroup]
    total_duplicate_file_waste_bytes: int


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(chunk_size):
            hasher.update(chunk)
    return hasher.hexdigest()


def iter_files(roots: Iterable[Path], follow_symlinks: bool = False) -> Iterable[Path]:
    for root in roots:
        for dirpath, _, filenames in os.walk(root, followlinks=follow_symlinks):
            base = Path(dirpath)
            for filename in filenames:
                yield base / filename


def choose_keep(entries: list[FileEntry]) -> FileEntry:
    """Prefer newest file, tie-break by shortest path for convenience."""
    return sorted(entries, key=lambda e: (-e.mtime, len(e.path), e.path))[0]


def build_duplicate_file_groups(file_entries: list[FileEntry]) -> list[DuplicateGroup]:
    by_digest: dict[str, list[FileEntry]] = defaultdict(list)
    for entry in file_entries:
        by_digest[entry.digest].append(entry)

    groups: list[DuplicateGroup] = []
    for digest, entries in by_digest.items():
        if len(entries) < 2:
            continue
        keep = choose_keep(entries)
        delete = [e.path for e in entries if e.path != keep.path]
        size_each = entries[0].size
        groups.append(
            DuplicateGroup(
                digest=digest,
                total_files=len(entries),
                size_each=size_each,
                wasted_bytes=(len(entries) - 1) * size_each,
                files=sorted(entries, key=lambda e: e.path),
                suggested_keep=keep.path,
                suggested_delete=sorted(delete),
            )
        )

    return sorted(groups, key=lambda g: g.wasted_bytes, reverse=True)


def build_directory_signature(
    dir_path: Path,
    file_lookup: dict[Path, FileEntry],
) -> tuple[str, int, int] | None:
    """Build a hashable signature for directory contents.

    Signature includes relative paths + file size + digest.
    Returns (signature, total_size, files_count) or None when directory has no files.
    """
    parts: list[str] = []
    total_size = 0
    files_count = 0

    for candidate in sorted(file_lookup):
        if dir_path == candidate.parent or dir_path in candidate.parents:
            rel = candidate.relative_to(dir_path).as_posix()
            entry = file_lookup[candidate]
            parts.append(f"{rel}|{entry.size}|{entry.digest}")
            total_size += entry.size
            files_count += 1

    if files_count == 0:
        return None

    signature = hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()
    return signature, total_size, files_count


def build_duplicate_directory_groups(file_entries: list[FileEntry]) -> list[DirectoryGroup]:
    file_lookup = {Path(entry.path): entry for entry in file_entries}
    all_dirs: set[Path] = set()

    for path in file_lookup:
        all_dirs.update(path.parents)

    by_signature: dict[str, list[tuple[Path, int, int]]] = defaultdict(list)
    for directory in all_dirs:
        sig = build_directory_signature(directory, file_lookup)
        if sig is None:
            continue
        signature, total_size, files_count = sig
        by_signature[signature].append((directory, total_size, files_count))

    groups: list[DirectoryGroup] = []
    for signature, dirs in by_signature.items():
        if len(dirs) < 2:
            continue
        # Keep only directories with identical total_size/files_count inside the same signature
        # (mostly redundant but gives easier diagnostics for users).
        size = dirs[0][1]
        files_count = dirs[0][2]
        groups.append(
            DirectoryGroup(
                signature=signature,
                total_dirs=len(dirs),
                total_size=size,
                files_count=files_count,
                dirs=sorted(str(d[0]) for d in dirs),
            )
        )

    return sorted(groups, key=lambda g: g.total_size, reverse=True)


def human_bytes(num: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB", "PB"]
    n = float(num)
    for unit in units:
        if n < 1024 or unit == units[-1]:
            return f"{n:.2f} {unit}"
        n /= 1024
    return f"{num} B"


def scan(
    roots: list[Path],
    min_size: int,
    follow_symlinks: bool,
    detect_directories: bool,
) -> ScanReport:
    size_buckets: dict[int, list[Path]] = defaultdict(list)
    skipped_files = 0

    for path in iter_files(roots, follow_symlinks=follow_symlinks):
        try:
            stat = path.stat()
            if not path.is_file() or stat.st_size < min_size:
                continue
            size_buckets[stat.st_size].append(path)
        except (PermissionError, FileNotFoundError, OSError):
            skipped_files += 1

    # Hash only sizes with >1 candidate.
    file_entries: list[FileEntry] = []
    for size, candidates in size_buckets.items():
        if len(candidates) < 2:
            continue
        for path in candidates:
            try:
                digest = sha256_file(path)
                stat = path.stat()
                file_entries.append(
                    FileEntry(
                        path=str(path),
                        size=size,
                        mtime=stat.st_mtime,
                        digest=digest,
                    )
                )
            except (PermissionError, FileNotFoundError, OSError):
                skipped_files += 1

    duplicate_file_groups = build_duplicate_file_groups(file_entries)
    duplicate_directory_groups = (
        build_duplicate_directory_groups(file_entries) if detect_directories else []
    )
    total_waste = sum(g.wasted_bytes for g in duplicate_file_groups)

    return ScanReport(
        scanned_roots=[str(r) for r in roots],
        scanned_files=sum(len(v) for v in size_buckets.values()),
        skipped_files=skipped_files,
        duplicate_file_groups=duplicate_file_groups,
        duplicate_directory_groups=duplicate_directory_groups,
        total_duplicate_file_waste_bytes=total_waste,
    )


def save_report(report: ScanReport, json_output: Path | None, text_output: Path | None) -> None:
    payload = {
        "scanned_roots": report.scanned_roots,
        "scanned_files": report.scanned_files,
        "skipped_files": report.skipped_files,
        "total_duplicate_file_waste_bytes": report.total_duplicate_file_waste_bytes,
        "duplicate_file_groups": [
            {
                **asdict(group),
                "files": [asdict(file_entry) for file_entry in group.files],
            }
            for group in report.duplicate_file_groups
        ],
        "duplicate_directory_groups": [asdict(group) for group in report.duplicate_directory_groups],
    }

    if json_output:
        json_output.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    lines = [
        "Duplicate Finder Report",
        "=" * 24,
        f"Roots scanned: {', '.join(report.scanned_roots)}",
        f"Files scanned (eligible by size): {report.scanned_files}",
        f"Skipped files: {report.skipped_files}",
        f"Potential reclaimable duplicate space: {human_bytes(report.total_duplicate_file_waste_bytes)}",
        "",
        f"Duplicate file groups: {len(report.duplicate_file_groups)}",
    ]

    for idx, group in enumerate(report.duplicate_file_groups, start=1):
        lines.extend(
            [
                f"\n[{idx}] Size each: {human_bytes(group.size_each)} | Copies: {group.total_files} | Wasted: {human_bytes(group.wasted_bytes)}",
                f"Digest: {group.digest}",
                f"Suggested keep: {group.suggested_keep}",
                "Suggested delete:",
            ]
        )
        lines.extend(f"  - {path}" for path in group.suggested_delete)

    lines.append("")
    lines.append(f"Duplicate directory groups: {len(report.duplicate_directory_groups)}")

    for idx, group in enumerate(report.duplicate_directory_groups, start=1):
        lines.extend(
            [
                f"\n[{idx}] Total size: {human_bytes(group.total_size)} | Files: {group.files_count} | Copies: {group.total_dirs}",
                f"Signature: {group.signature}",
                "Directories:",
            ]
        )
        lines.extend(f"  - {d}" for d in group.dirs)

    content = "\n".join(lines).rstrip() + "\n"
    if text_output:
        text_output.write_text(content, encoding="utf-8")
    else:
        print(content)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Scan for duplicate files/directories and generate safe deletion suggestions."
    )
    parser.add_argument(
        "roots",
        nargs="+",
        type=Path,
        help="One or more directories to scan.",
    )
    parser.add_argument(
        "--min-size",
        type=int,
        default=1024,
        help="Minimum file size in bytes to include (default: 1024).",
    )
    parser.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="Follow symlinked directories while walking the tree.",
    )
    parser.add_argument(
        "--no-directory-check",
        action="store_true",
        help="Skip duplicate directory detection.",
    )
    parser.add_argument(
        "--json-output",
        type=Path,
        help="Path to save JSON report.",
    )
    parser.add_argument(
        "--text-output",
        type=Path,
        help="Path to save text report (defaults to stdout).",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    roots = [p.expanduser().resolve() for p in args.roots]

    report = scan(
        roots=roots,
        min_size=max(args.min_size, 1),
        follow_symlinks=args.follow_symlinks,
        detect_directories=not args.no_directory_check,
    )

    save_report(
        report=report,
        json_output=args.json_output,
        text_output=args.text_output,
    )


if __name__ == "__main__":
    main()
