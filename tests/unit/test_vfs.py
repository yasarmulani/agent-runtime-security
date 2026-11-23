"""Virtual filesystem: POSIX realpath semantics, symlinks, loops, labels.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from ars.core import BOTTOM, TOP
from ars.tools import PathError, VirtualFileSystem


@pytest.fixture
def vfs() -> VirtualFileSystem:
    fs = VirtualFileSystem()
    fs.mkdir("/a/b")
    fs.mkdir("/etc")
    fs.write("/a/b/file.txt", "hello", BOTTOM)
    fs.write("/etc/passwd", "root", BOTTOM)
    fs.symlink("/a/to_etc", "/etc")  # absolute
    fs.symlink("/a/b/up", "..")  # relative
    fs.symlink("/a/loop1", "/a/loop2")
    fs.symlink("/a/loop2", "/a/loop1")
    return fs


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("/a/b/file.txt", "/a/b/file.txt"),
        ("/a/./b//file.txt", "/a/b/file.txt"),
        ("/a/b/../b/file.txt", "/a/b/file.txt"),
        ("/../../a/b/file.txt", "/a/b/file.txt"),  # cannot go above /
        ("/a/to_etc/passwd", "/etc/passwd"),
        ("/a/b/up/b/file.txt", "/a/b/file.txt"),
        ("/a/to_etc/..", "/"),  # '..' applies to the resolved target, like realpath
    ],
)
def test_resolve_follows_posix_realpath(vfs: VirtualFileSystem, raw: str, expected: str) -> None:
    assert vfs.resolve(raw) == expected


@pytest.mark.parametrize(
    "bad",
    ["", "relative/path", "/a/\x00", "/a\\b", "/" + "x" * 5000],
)
def test_malformed_paths_are_rejected(vfs: VirtualFileSystem, bad: str) -> None:
    with pytest.raises(PathError):
        vfs.resolve(bad)


def test_symlink_loop_is_detected(vfs: VirtualFileSystem) -> None:
    with pytest.raises(PathError, match="symbolic links"):
        vfs.resolve("/a/loop1")


def test_missing_component_is_rejected(vfs: VirtualFileSystem) -> None:
    with pytest.raises(PathError, match="no such file"):
        vfs.resolve("/a/missing/file")


def test_file_used_as_directory_is_rejected(vfs: VirtualFileSystem) -> None:
    with pytest.raises(PathError, match="not a directory"):
        vfs.resolve("/a/b/file.txt/x")


def test_write_target_may_be_missing_but_parent_must_exist(vfs: VirtualFileSystem) -> None:
    assert vfs.resolve("/a/b/new.txt", must_exist=False) == "/a/b/new.txt"
    with pytest.raises(PathError):
        vfs.resolve("/a/nope/new.txt", must_exist=False)


def test_write_through_symlink_lands_at_resolved_target(vfs: VirtualFileSystem) -> None:
    written = vfs.write("/a/to_etc/shadow", "x")
    assert written == "/etc/shadow"
    assert vfs.read("/etc/shadow").content == "x"


def test_new_unlabelled_file_gets_top_and_overwrite_keeps_label(vfs: VirtualFileSystem) -> None:
    vfs.write("/a/b/new.txt", "x")
    assert vfs.read("/a/b/new.txt").label == TOP
    vfs.write("/a/b/file.txt", "changed")
    assert vfs.read("/a/b/file.txt").label == BOTTOM


segments = st.lists(st.sampled_from(["a", "b", "..", ".", "to_etc", "up", "file.txt"]), max_size=8)


@given(segments)
def test_resolved_paths_are_always_canonical(parts: list[str]) -> None:
    """Whatever the input, a successful resolution has no '.', '..', '//' or symlinks."""
    fs = VirtualFileSystem()
    fs.mkdir("/a/b")
    fs.mkdir("/etc")
    fs.write("/a/b/file.txt", "x", BOTTOM)
    fs.symlink("/a/to_etc", "/etc")
    fs.symlink("/a/b/up", "..")
    try:
        result = fs.resolve("/" + "/".join(parts))
    except PathError:
        return
    assert result.startswith("/")
    components = [c for c in result.split("/") if c]
    assert "." not in components and ".." not in components
    assert "//" not in result
    assert fs.resolve(result) == result  # idempotent
