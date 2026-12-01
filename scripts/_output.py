"""Protect input files when publishing local annotation artifacts."""

from collections.abc import Sequence
import errno
import os
from pathlib import Path
import stat
import tempfile


def check_output(path: Path, protected: Sequence[Path], *, require_writable: bool = True) -> Path:
    """Resolve an output, including dangling symlinks, and check for file aliases."""
    destination = path.resolve()
    exists = destination.exists()
    for other in protected:
        if destination == other.resolve() or (exists and other.exists() and destination.samefile(other)):
            raise ValueError(f"{path}: output would overwrite input or other output {other}")
    if exists:
        if not destination.is_file():
            raise ValueError(f"{path}: output must be a regular file")
        if require_writable and not os.access(destination, os.W_OK):
            raise PermissionError(errno.EACCES, "Permission denied", str(path))
    return destination


def write_output(path: Path, text: str, protected: Sequence[Path]) -> None:
    """Publish complete UTF-8 text on the destination filesystem, retaining file mode."""
    destination = check_output(path, protected)
    try:
        previous_mode = stat.S_IMODE(destination.stat().st_mode) if destination.exists() else None
        with tempfile.TemporaryDirectory(prefix=".guardianai-", dir=destination.parent) as staging:
            temporary = Path(staging) / destination.name
            temporary.write_text(text, encoding="utf-8")
            if previous_mode is not None:
                temporary.chmod(previous_mode)
            temporary.replace(destination)
    except OSError as exc:
        raise OSError(exc.errno, exc.strerror, str(path)) from exc
