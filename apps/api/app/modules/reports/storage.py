from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from uuid import uuid4

logger = logging.getLogger(__name__)

_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.pdf$")


def ensure_reports_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def new_report_file_name() -> str:
    return f"{uuid4()}.pdf"


def is_safe_report_file_name(name: str) -> bool:
    if not name or "/" in name or "\\" in name or ".." in name:
        return False
    return bool(_SAFE_NAME_RE.fullmatch(name))


def resolve_report_path(reports_dir: Path, file_name: str) -> Path | None:
    if not is_safe_report_file_name(file_name):
        return None
    base = reports_dir.resolve()
    candidate = (base / file_name).resolve()
    try:
        candidate.relative_to(base)
    except ValueError:
        return None
    if candidate.parent != base:
        return None
    return candidate


def write_report_file(reports_dir: Path, file_name: str, content: bytes) -> Path:
    ensure_reports_dir(reports_dir)
    path = resolve_report_path(reports_dir, file_name)
    if path is None:
        raise ValueError("Unsafe report file name")
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "wb") as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    return path


def delete_report_file(reports_dir: Path, file_name: str) -> bool:
    path = resolve_report_path(reports_dir, file_name)
    if path is None:
        return False
    try:
        path.unlink()
        return True
    except FileNotFoundError:
        return False
    except OSError:
        logger.warning("report_file_delete_failed name=%s", file_name)
        return False


def cleanup_orphan_report_files(reports_dir: Path, known_file_names: set[str]) -> int:
    if not reports_dir.exists():
        return 0
    removed = 0
    for entry in reports_dir.iterdir():
        if not entry.is_file():
            continue
        name = entry.name
        if name.endswith(".tmp"):
            # best-effort stale temp cleanup
            try:
                entry.unlink()
                removed += 1
            except OSError:
                pass
            continue
        if not is_safe_report_file_name(name):
            continue
        if name not in known_file_names:
            try:
                entry.unlink()
                removed += 1
            except OSError:
                logger.warning("orphan_report_cleanup_failed name=%s", name)
    return removed
