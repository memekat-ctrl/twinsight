"""Unsafe ZIP files must be refused before anything is written."""
import io
import stat
import zipfile

import pytest

from app.services.safe_zip import UnsafeZipError, ZipLimits, extract_zip

LIMITS = ZipLimits(max_entries=50, max_unzipped_bytes=1024 * 1024)


def write_zip(tmp_path, entries, name="up.zip"):
    path = tmp_path / name
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for entry in entries:
            if isinstance(entry, zipfile.ZipInfo):
                zf.writestr(entry, "x")
            else:
                zf.writestr(entry[0], entry[1])
    return path


def test_normal_zip_extracts(tmp_path):
    path = write_zip(tmp_path, [("package/manifest.json", "{}"), ("package/network/configs/a.cfg", "hostname A")])
    extract_zip(path, tmp_path / "out", LIMITS)
    assert (tmp_path / "out" / "package" / "network" / "configs" / "a.cfg").read_text() == "hostname A"


@pytest.mark.parametrize("bad_name", ["../evil.txt", "package/../../evil.txt", "/etc/evil", "C:/evil.txt",
                                      "..\\evil.txt", "package\\..\\..\\evil.txt"])
def test_paths_escaping_the_folder_are_refused(tmp_path, bad_name):
    path = write_zip(tmp_path, [(bad_name, "x")])
    with pytest.raises(UnsafeZipError, match="Unsafe path"):
        extract_zip(path, tmp_path / "out", LIMITS)
    assert not (tmp_path / "evil.txt").exists() and not (tmp_path / "out").exists()


def test_symlinks_are_refused(tmp_path):
    info = zipfile.ZipInfo("package/link")
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    path = write_zip(tmp_path, [info])
    with pytest.raises(UnsafeZipError, match="Symbolic links"):
        extract_zip(path, tmp_path / "out", LIMITS)


def test_zip_bomb_is_refused_before_unpacking(tmp_path):
    # 5 MB of zeros compresses to a few KB but unpacks above the 1 MB limit.
    path = write_zip(tmp_path, [("package/big.bin", "\0" * (5 * 1024 * 1024))])
    assert path.stat().st_size < 100 * 1024
    with pytest.raises(UnsafeZipError, match="allowed size"):
        extract_zip(path, tmp_path / "out", LIMITS)
    assert not (tmp_path / "out").exists()


def test_too_many_entries_are_refused(tmp_path):
    path = write_zip(tmp_path, [(f"package/f{i}.txt", "x") for i in range(51)])
    with pytest.raises(UnsafeZipError, match="Too many files"):
        extract_zip(path, tmp_path / "out", LIMITS)


def test_duplicate_names_are_refused(tmp_path):
    path = tmp_path / "dup.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("package/a.txt", "1")
        zf.writestr("package/A.txt", "2")  # same file on Windows
    with pytest.raises(UnsafeZipError, match="Duplicate"):
        extract_zip(path, tmp_path / "out", LIMITS)


def test_not_a_zip_is_refused(tmp_path):
    path = tmp_path / "fake.zip"
    path.write_bytes(b"this is not a zip")
    with pytest.raises(UnsafeZipError, match="not a valid ZIP"):
        extract_zip(path, tmp_path / "out", LIMITS)


def test_lying_size_headers_are_caught_while_writing(tmp_path, monkeypatch):
    # Even if the declared sizes look small, real bytes written are counted.
    path = write_zip(tmp_path, [("package/big.bin", "\0" * (2 * 1024 * 1024))])
    import app.services.safe_zip as sz
    real_inspect = sz.inspect_zip
    def lying_inspect(zip_path, limits):
        entries = real_inspect(zip_path, ZipLimits(limits.max_entries, 10**9))
        return entries
    monkeypatch.setattr(sz, "inspect_zip", lying_inspect)
    with pytest.raises(UnsafeZipError, match="allowed size"):
        extract_zip(path, tmp_path / "out", LIMITS)
