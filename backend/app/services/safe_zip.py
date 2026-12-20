"""Safe handling of uploaded ZIP files.

Everything is checked BEFORE anything is written to disk:
- it really is a ZIP, and no entry is encrypted;
- the number of entries and the total UNZIPPED size stay under limits
  (a tiny ZIP can unpack into gigabytes: a "zip bomb");
- no entry escapes the target folder (absolute paths, drive letters, "..");
- no symbolic links and no duplicate names.
Files are then written one by one to paths we built ourselves; extractall() is never used.
"""
import stat
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath


class UnsafeZipError(ValueError):
    pass


@dataclass(frozen=True)
class ZipLimits:
    max_entries: int
    max_unzipped_bytes: int


# SECURITY: "zip slip" defence. Entry names are chosen by the uploader, so absolute paths, Windows drive letters
# and ".." are refused before extraction; a crafted ZIP could otherwise write files outside the upload folder.
def _safe_parts(name: str) -> tuple[str, ...]:
    if "\\" in name:
        name = name.replace("\\", "/")
    path = PurePosixPath(name)
    if path.is_absolute() or (path.parts and ":" in path.parts[0]):
        raise UnsafeZipError(f"Unsafe path in ZIP: {name!r}")
    parts = tuple(p for p in path.parts if p not in ("", "."))
    if not parts or any(p == ".." for p in parts):
        raise UnsafeZipError(f"Unsafe path in ZIP: {name!r}")
    return parts


def inspect_zip(zip_path: Path, limits: ZipLimits) -> list[tuple[zipfile.ZipInfo, tuple[str, ...]]]:
    if not zipfile.is_zipfile(zip_path):
        raise UnsafeZipError("The upload is not a valid ZIP file.")
    with zipfile.ZipFile(zip_path) as zf:
        infos = zf.infolist()
    if len(infos) > limits.max_entries:
        raise UnsafeZipError(f"Too many files in ZIP ({len(infos)} > {limits.max_entries}).")
    # SECURITY: zip-bomb limit, first pass, on the sizes the archive declares. extract_zip counts the real bytes
    # again, because a hostile archive can declare a small size and still unpack into gigabytes.
    total = sum(i.file_size for i in infos)
    if total > limits.max_unzipped_bytes:
        raise UnsafeZipError("The ZIP unpacks to more than the allowed size.")
    seen: set[tuple[str, ...]] = set()
    checked = []
    for info in infos:
        if info.flag_bits & 0x1:
            raise UnsafeZipError("Encrypted ZIP entries are not accepted.")
        mode = info.external_attr >> 16
        if stat.S_ISLNK(mode):
            raise UnsafeZipError(f"Symbolic links are not accepted: {info.filename!r}")
        parts = _safe_parts(info.filename)
        key = tuple(p.lower() for p in parts)
        if key in seen:
            raise UnsafeZipError(f"Duplicate path in ZIP: {info.filename!r}")
        seen.add(key)
        checked.append((info, parts))
    return checked


def extract_zip(zip_path: Path, target: Path, limits: ZipLimits) -> None:
    entries = inspect_zip(zip_path, limits)
    target = target.resolve()
    target.mkdir(parents=True, exist_ok=False)
    written = 0
    with zipfile.ZipFile(zip_path) as zf:
        for info, parts in entries:
            dest = target.joinpath(*parts).resolve()
            if not dest.is_relative_to(target):
                raise UnsafeZipError(f"Unsafe path in ZIP: {info.filename!r}")
            if info.is_dir():
                dest.mkdir(parents=True, exist_ok=True)
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(dest, "wb") as out:
                while chunk := src.read(64 * 1024):
                    written += len(chunk)
                    # Do not trust the sizes declared in the ZIP header; count real bytes.
                    if written > limits.max_unzipped_bytes:
                        raise UnsafeZipError("The ZIP unpacks to more than the allowed size.")
                    out.write(chunk)
