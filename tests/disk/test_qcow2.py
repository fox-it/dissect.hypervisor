from __future__ import annotations

import gzip
import hashlib
import io
from pathlib import Path
from typing import BinaryIO
from unittest.mock import patch

import pytest

from dissect.hypervisor.disk.qcow2 import QCow2, QCow2Stream
from dissect.hypervisor.exceptions import Error
from tests._util import absolute_path


def mock_open_gz(self: Path, *args, **kwargs) -> BinaryIO:
    return gzip.open(self if self.suffix.lower() == ".gz" else self.with_suffix(self.suffix + ".gz"))


@pytest.mark.parametrize(
    "path",
    [
        "_data/disk/qcow2/basic.qcow2.gz",
        "_data/disk/qcow2/basic-zstd.qcow2.gz",
    ],
)
def test_basic(path: str) -> None:
    with gzip.open(absolute_path(path), "rb") as fh:
        qcow2 = QCow2(fh)

        assert qcow2.backing_file is None
        assert qcow2.data_file is qcow2.fh
        assert qcow2.size == 536870912

        with qcow2.open() as stream:
            for i in range(255):
                assert stream.read(1024 * 1024).strip(bytes([i])) == b"", f"Mismatch at offset {i * 1024 * 1024:#x}"


def test_data_file() -> None:
    path = absolute_path("_data/disk/qcow2/data-file.qcow2.gz")

    # Test with file handle
    with gzip.open(path, "rb") as fh:
        with pytest.raises(Error, match=r"data-file required but not provided \(image_data_file = 'data-file.bin'\)"):
            QCow2(fh)

        with gzip.open(path.with_name("data-file.bin.gz"), "rb") as fh_bin:
            qcow2 = QCow2(fh, data_file=fh_bin)

            assert qcow2.backing_file is None
            assert qcow2.data_file is fh_bin

            with qcow2.open() as stream:
                for i in range(255):
                    assert stream.read(1024 * 1024).strip(bytes([i])) == b"", f"Mismatch at offset {i * 1024 * 1024:#x}"

        # Test with allow_no_data_file
        qcow2 = QCow2(fh, allow_no_data_file=True)
        assert qcow2.data_file is None
        with pytest.raises(Error, match=r"data-file required but not provided \(image_data_file = 'data-file.bin'\)"):
            qcow2.open()

    # Test with Path
    with patch.object(Path, "open", mock_open_gz), patch.object(Path, "exists", return_value=True):
        qcow2 = QCow2(path)

        assert qcow2.backing_file is None
        assert qcow2.data_file is not qcow2.fh

        with qcow2.open() as stream:
            for i in range(255):
                assert stream.read(1024 * 1024).strip(bytes([i])) == b"", f"Mismatch at offset {i * 1024 * 1024:#x}"

    # Test with absolute path
    with patch.object(Path, "open", lambda *args: None), patch.object(Path, "exists", return_value=False):
        qcow2.image_data_file = "/absolute/path/to/nothing.qcow2"
        with pytest.raises(
            Error,
            match=r"data-file '(?:[A-Z]:\\+)?[/\\]+absolute[/\\]+path[/\\]+to[/\\]+nothing\.qcow2' not found \(image_data_file = '/absolute/path/to/nothing\.qcow2'\)",  # noqa: E501
        ):
            qcow2._open_data_file(None)


def test_backing_file() -> None:
    file1 = absolute_path("_data/disk/qcow2/backing-chain-1.qcow2.gz")
    file2 = absolute_path("_data/disk/qcow2/backing-chain-2.qcow2.gz")
    file3 = absolute_path("_data/disk/qcow2/backing-chain-3.qcow2.gz")

    # Test with file handle
    with gzip.open(file1, "rb") as fh1, gzip.open(file2, "rb") as fh2, gzip.open(file3, "rb") as fh3:
        with pytest.raises(
            Error, match=r"backing-file required but not provided \(auto_backing_file = 'backing-chain-2.qcow2'\)"
        ):
            QCow2(fh1)

        with pytest.raises(
            Error, match=r"backing-file required but not provided \(auto_backing_file = 'backing-chain-3.qcow2'\)"
        ):
            QCow2(fh1, backing_file=fh2)

        backing2 = QCow2(fh2, backing_file=fh3)
        assert isinstance(backing2.backing_file, QCow2Stream)

        qcow2 = QCow2(fh1, backing_file=backing2.open())
        assert isinstance(qcow2.backing_file, QCow2Stream)

        # Test with allow_no_backing_file
        qcow2 = QCow2(fh1, allow_no_backing_file=True)
        assert qcow2.backing_file is None
        with pytest.raises(
            Error, match=r"backing-file required but not provided \(auto_backing_file = 'backing-chain-2.qcow2'\)"
        ):
            qcow2.open()

    # Test with Path
    with patch.object(Path, "open", mock_open_gz), patch.object(Path, "exists", return_value=True):
        qcow2 = QCow2(file1)

        assert isinstance(qcow2.backing_file, QCow2Stream)
        assert qcow2.backing_file.qcow2.fh.name == str(file2)

        assert isinstance(qcow2.backing_file.qcow2.backing_file, QCow2Stream)
        assert qcow2.backing_file.qcow2.backing_file.qcow2.fh.name == str(file3)

        # Test reading through the backing chain
        with QCow2(file3).open() as stream:
            assert stream.read(1024 * 1024).strip(b"\x00") == b"Something here"
            assert stream.read(1024 * 1024).strip(b"\x00") == b"Something here too"
            assert stream.read(1024 * 1024).strip(b"\x00") == b"Something here three"
            assert stream.read(1024 * 1024).strip(b"\x00") == b""
            assert stream.read(1024 * 1024).strip(b"\x00") == b""

        with QCow2(file2).open() as stream:
            assert stream.read(1024 * 1024).strip(b"\x00") == b"Nothing here"
            assert stream.read(1024 * 1024).strip(b"\x00") == b"Something here too"
            assert stream.read(1024 * 1024).strip(b"\x00") == b"Something here three"
            assert stream.read(1024 * 1024).strip(b"\x00") == b"Something here four"
            assert stream.read(1024 * 1024).strip(b"\x00") == b""

        with QCow2(file1).open() as stream:
            assert stream.read(1024 * 1024).strip(b"\x00") == b"Nothing here"
            assert stream.read(1024 * 1024).strip(b"\x00") == b"Nothing here two"
            assert stream.read(1024 * 1024).strip(b"\x00") == b"Something here three"
            assert stream.read(1024 * 1024).strip(b"\x00") == b"Something here four"
            assert stream.read(1024 * 1024).strip(b"\x00") == b"Something here five"

    # Test with absolute path
    with patch.object(Path, "open", lambda *args: None), patch.object(Path, "exists", return_value=False):
        qcow2.auto_backing_file = "/absolute/path/to/nothing.qcow2"
        with pytest.raises(
            Error,
            match=r"backing-file '(?:[A-Z]:\\+)?[/\\]+absolute[/\\]+path[/\\]+to[/\\]+nothing\.qcow2' not found \(auto_backing_file = '/absolute/path/to/nothing\.qcow2'\)",  # noqa: E501
        ):
            qcow2._open_backing_file(None)


def _sector_pattern(tag: bytes, size: int) -> bytes:
    # Every 512 byte sector holds the tag and its sector number, repeated
    buf = bytearray()
    for sector in range((size + 511) // 512):
        unit = tag + b"%08x" % sector
        buf += (unit * (512 // len(unit) + 1))[: min(512, size - sector * 512)]
    return bytes(buf)


def test_backing_file_smaller() -> None:
    # grow-backing.qcow2: 192 KiB of sector pattern "base", converted from raw with qemu-img
    # grow-overlay.qcow2: qemu-img create -b grow-backing.qcow2 -F qcow2 with a size of 512 KiB,
    # then qemu-io "write -P 0xcd 64K 4K" and "write -P 0xab 320K 64K"
    overlay = absolute_path("_data/disk/qcow2/grow-overlay.qcow2.gz")

    expected = bytearray(_sector_pattern(b"base", 192 * 1024).ljust(512 * 1024, b"\x00"))
    expected[64 * 1024 : 68 * 1024] = b"\xcd" * 4096
    expected[320 * 1024 : 384 * 1024] = b"\xab" * 65536

    with patch.object(Path, "open", mock_open_gz), patch.object(Path, "exists", return_value=True):
        qcow2 = QCow2(overlay)
        assert qcow2.size == 512 * 1024
        assert qcow2.backing_file.size == 192 * 1024

        with qcow2.open() as stream:
            # One read that covers the backing data, the area past the end of the backing file
            # and the cluster that only exists in the overlay
            assert stream.read() == expected

            stream.seek(128 * 1024)
            assert stream.read(320 * 1024) == expected[128 * 1024 : 448 * 1024]

            stream.seek(256 * 1024)
            assert stream.read(65536) == bytes(65536)

    # A raw backing file whose size is not a multiple of the sector size
    # The overlay holds the entire cluster at 64 KiB (copied from the qcow2 backing on write)
    raw = _sector_pattern(b"raw", 100_000)
    with gzip.open(overlay, "rb") as fh:
        qcow2 = QCow2(fh, backing_file=io.BytesIO(raw))

        expected[:65536] = raw[:65536]
        expected[128 * 1024 : 192 * 1024] = bytes(65536)

        with qcow2.open() as stream:
            assert stream.read() == expected


def test_snapshot() -> None:
    with gzip.open(absolute_path("_data/disk/qcow2/snapshot.qcow2.gz"), "rb") as fh:
        qcow2 = QCow2(fh)

        assert qcow2.backing_file is None
        assert qcow2.data_file is qcow2.fh
        assert qcow2.size == 536870912

        with qcow2.open() as stream:
            assert stream.read(4 * 1024 * 1024).strip(b"\x00") == b""

        assert len(qcow2.snapshots) == 2
        assert qcow2.snapshots[0].id == "1"
        assert qcow2.snapshots[0].name == "you can't see me"
        assert qcow2.snapshots[1].id == "2"
        assert qcow2.snapshots[1].name == "confused"

        with qcow2.snapshots[1].open() as stream:
            assert hashlib.sha1(stream.read(813857)).hexdigest() == "c97f53aece77ea49099d15e5f53af3af5f62fb54"

        with qcow2.snapshots[0].open() as stream:
            assert hashlib.sha1(stream.read(2261577)).hexdigest() == "2c7a6b5f6b5c4739f6d24c11e86c764bdf86096f"
