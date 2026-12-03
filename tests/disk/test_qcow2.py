from __future__ import annotations

import gzip
import hashlib
from itertools import islice
from pathlib import Path
from typing import BinaryIO
from unittest.mock import patch

import pytest

from dissect.hypervisor.disk.c_qcow2 import QCow2SubclusterType
from dissect.hypervisor.disk.qcow2 import QCow2, QCow2Stream, get_subcluster_range_type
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


@pytest.mark.parametrize(
    ("l2_entry", "l2_bitmap", "sc_from", "expected"),
    [
        (0x50000, 0x00000000_000000FF, 0, (QCow2SubclusterType.QCOW2_SUBCLUSTER_NORMAL, 8)),
        (0x50000, 0x00000000_000000FF, 3, (QCow2SubclusterType.QCOW2_SUBCLUSTER_NORMAL, 5)),
        (0x50000, 0x00000000_FFFFFFFF, 0, (QCow2SubclusterType.QCOW2_SUBCLUSTER_NORMAL, 32)),
        (0x50000, 0x00003F00_FFFFC0FF, 8, (QCow2SubclusterType.QCOW2_SUBCLUSTER_ZERO_ALLOC, 6)),
        (0x50000, 0x00003F00_FFFFC0FF, 14, (QCow2SubclusterType.QCOW2_SUBCLUSTER_NORMAL, 18)),
        (0x50000, 0x00000000_C0030000, 0, (QCow2SubclusterType.QCOW2_SUBCLUSTER_UNALLOCATED_ALLOC, 16)),
        (0x50000, 0x00000000_C0030000, 18, (QCow2SubclusterType.QCOW2_SUBCLUSTER_UNALLOCATED_ALLOC, 12)),
        (0, 0xFFFFFFFF_00000000, 0, (QCow2SubclusterType.QCOW2_SUBCLUSTER_ZERO_PLAIN, 32)),
        (0, 0x0000000F_00000000, 1, (QCow2SubclusterType.QCOW2_SUBCLUSTER_ZERO_PLAIN, 3)),
        (0, 0x00000010_00000000, 0, (QCow2SubclusterType.QCOW2_SUBCLUSTER_UNALLOCATED_PLAIN, 4)),
        (0, 0x00000000_00000000, 0, (QCow2SubclusterType.QCOW2_SUBCLUSTER_UNALLOCATED_PLAIN, 32)),
        (0, 0x00000000_00000000, 31, (QCow2SubclusterType.QCOW2_SUBCLUSTER_UNALLOCATED_PLAIN, 1)),
    ],
)
def test_subcluster_range_type(
    l2_entry: int, l2_bitmap: int, sc_from: int, expected: tuple[QCow2SubclusterType, int]
) -> None:
    # The lower 32 bits of the bitmap are the allocation bits, the upper 32 bits the zero bits
    with gzip.open(absolute_path("_data/disk/qcow2/extl2.qcow2.gz"), "rb") as fh:
        qcow2 = QCow2(fh)
        assert qcow2.has_subclusters
        assert get_subcluster_range_type(qcow2, l2_entry, l2_bitmap, sc_from) == expected


def test_extended_l2() -> None:
    # extl2.qcow2: qemu-img create -f qcow2 -o extended_l2=on,cluster_size=16K 256K, 20 KiB of data at the start,
    # then qemu-io "write -z 4K 3K", "write -P 0x44 40K 1K", "write -P 0x55 47K 3K", "discard 48K 16K",
    # "write -c -P 0x66 64K 16K" and "write -P 0x77 255K 1K"
    # extl2-overlay.qcow2: the same options on top of extl2-backing.qcow2 (256 KiB of data, no subclusters),
    # then qemu-io "write -P 0x11 1K 2K", "write -z 8K 1K", "write -P 0x22 30K 6K", "write -z 64K 16K",
    # "discard 100K 4K", "write -c -P 0x33 128K 16K" and "write -z 160K 2K"
    # The hashes are of qemu-img convert -O raw of each image
    with gzip.open(absolute_path("_data/disk/qcow2/extl2.qcow2.gz"), "rb") as fh, QCow2(fh).open() as stream:
        # Bounded, a run length of 0 or less never finishes
        runs = list(islice(stream._yield_runs(0, stream.size), 256))
        assert all(run_length > 0 for _, _, _, run_length in runs)
        assert sum(run_length for _, _, _, run_length in runs) == stream.size

        assert hashlib.sha1(stream.read()).hexdigest() == "751aec3c8bb307cf24c852b3f412bdca80c3b7f9"

        # Reads that start and end inside a cluster
        stream.seek(0x9E00)
        assert stream.read(0x800) == bytes(0x200) + b"\x44" * 0x400 + bytes(0x200)
        stream.seek(0xBA00)
        assert stream.read(0x1000) == bytes(0x200) + b"\x55" * 0x400 + bytes(0xA00)

    overlay = absolute_path("_data/disk/qcow2/extl2-overlay.qcow2.gz")
    with patch.object(Path, "open", mock_open_gz), patch.object(Path, "exists", return_value=True):
        qcow2 = QCow2(overlay)
        assert qcow2.has_subclusters
        assert not qcow2.backing_file.qcow2.has_subclusters

        with qcow2.open() as stream:
            assert hashlib.sha1(stream.read()).hexdigest() == "bfdf0b9d1794b3ecd164c78f7bc82b1fc194c8e3"

            # The subclusters around the data at 1K are not allocated and still read from the backing file
            with QCow2(overlay.with_name("extl2-backing.qcow2.gz")).open() as backing:
                base = backing.read(0x1000)
            stream.seek(0)
            assert stream.read(0x1000) == base[:0x400] + b"\x11" * 0x800 + base[0xC00:]
