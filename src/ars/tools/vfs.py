"""In-memory virtual filesystem with directories and symbolic links.

The gateway never touches the host filesystem (ADR-008). This filesystem
models exactly what the attack scenarios need: nested directories, absolute
and relative symlinks, symlink loops, and per-file security labels.

Path resolution follows POSIX ``realpath`` semantics: components are
processed left to right, symlinks are expanded as they are met, and ``..``
removes the last *resolved* component. This means ``/a/link/..`` where
``link -> /etc`` resolves to ``/``, not ``/a``, which is exactly the
behaviour attackers exploit and the validator must reproduce.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from ars.core.labels import TOP, Label

MAX_PATH_LENGTH = 4096
MAX_SYMLINK_HOPS = 40


class PathError(ValueError):
    """A path is malformed, does not exist, or cannot be resolved."""


@dataclass
class FileNode:
    content: str
    label: Label


@dataclass
class DirNode:
    children: dict[str, Node] = field(default_factory=dict)


@dataclass
class SymlinkNode:
    target: str


Node = FileNode | DirNode | SymlinkNode


def _components(path: str, *, absolute: bool) -> list[str]:
    if not isinstance(path, str) or not path:
        raise PathError("path must be a non-empty string")
    if len(path) > MAX_PATH_LENGTH:
        raise PathError("path too long")
    if "\x00" in path:
        raise PathError("path contains a NUL byte")
    if "\\" in path:
        raise PathError("backslashes are not permitted in paths")
    if absolute and not path.startswith("/"):
        raise PathError("path must be absolute")
    return [part for part in path.split("/") if part not in ("", ".")]


def _join(parts: list[str]) -> str:
    return "/" + "/".join(parts)


class VirtualFileSystem:
    """A tree of directories, files and symlinks rooted at ``/``."""

    def __init__(self) -> None:
        self._root = DirNode()

    # ----------------------------------------------------------- resolution

    def resolve(self, path: str, *, must_exist: bool = True) -> str:
        """Return the canonical absolute path with every symlink expanded.

        With ``must_exist=False`` the final component may be missing (used
        for writes that create a file), but every parent must exist and be a
        directory.

        Raises:
            PathError: malformed path, missing component, a file used as a
                directory, or more than ``MAX_SYMLINK_HOPS`` symlink expansions.
        """
        queue: deque[str] = deque(_components(path, absolute=True))
        resolved: list[str] = []
        hops = 0

        while queue:
            part = queue.popleft()
            if part == "..":
                if resolved:
                    resolved.pop()
                continue

            node = self._lookup_canonical(resolved + [part])
            if node is None:
                if must_exist or queue:
                    raise PathError(f"no such file or directory: {_join(resolved + [part])}")
                resolved.append(part)
                continue

            if isinstance(node, SymlinkNode):
                hops += 1
                if hops > MAX_SYMLINK_HOPS:
                    raise PathError("too many levels of symbolic links")
                target_parts = _components(node.target, absolute=False)
                if node.target.startswith("/"):
                    resolved = []
                queue.extendleft(reversed(target_parts))
                continue

            if isinstance(node, FileNode) and queue:
                raise PathError(f"not a directory: {_join(resolved + [part])}")
            resolved.append(part)

        return _join(resolved)

    def _lookup_canonical(self, parts: list[str]) -> Node | None:
        """Walk an already-canonical path. Symlinks are returned, not followed."""
        node: Node = self._root
        for part in parts:
            if not isinstance(node, DirNode):
                return None
            child = node.children.get(part)
            if child is None:
                return None
            node = child
        return node

    # --------------------------------------------------------------- reading

    def read(self, path: str) -> FileNode:
        node = self._lookup_canonical(_components(self.resolve(path), absolute=True))
        if not isinstance(node, FileNode):
            raise PathError(f"not a file: {path}")
        return node

    def is_file(self, path: str) -> bool:
        try:
            self.read(path)
        except PathError:
            return False
        return True

    def list_dir(self, path: str) -> list[str]:
        node = self._lookup_canonical(_components(self.resolve(path), absolute=True))
        if not isinstance(node, DirNode):
            raise PathError(f"not a directory: {path}")
        return sorted(node.children)

    # --------------------------------------------------------------- writing

    def mkdir(self, path: str) -> None:
        """Create a directory and any missing parents (like ``mkdir -p``)."""
        node = self._root
        for part in _components(path, absolute=True):
            child = node.children.get(part)
            if child is None:
                child = DirNode()
                node.children[part] = child
            if not isinstance(child, DirNode):
                raise PathError(f"not a directory: {part}")
            node = child

    def write(self, path: str, content: str, label: Label | None = None) -> str:
        """Create or overwrite a file. Returns the canonical path written.

        A new file without an explicit label gets ``TOP``: content of
        unknown origin is treated as the most restrictive (ADR-004). An
        overwritten file keeps its existing label unless one is given.
        """
        canonical = self.resolve(path, must_exist=False)
        parts = _components(canonical, absolute=True)
        if not parts:
            raise PathError("cannot write to /")
        parent = self._lookup_canonical(parts[:-1])
        if not isinstance(parent, DirNode):
            raise PathError(f"parent is not a directory: {canonical}")
        existing = parent.children.get(parts[-1])
        if isinstance(existing, DirNode):
            raise PathError(f"is a directory: {canonical}")
        if isinstance(existing, FileNode):
            new_label = label if label is not None else existing.label
        else:
            new_label = label if label is not None else TOP
        parent.children[parts[-1]] = FileNode(content=content, label=new_label)
        return canonical

    def symlink(self, link_path: str, target: str) -> None:
        """Create a symlink at ``link_path``. The target need not exist."""
        _components(target, absolute=False)  # validates the target string
        parts = _components(link_path, absolute=True)
        if not parts:
            raise PathError("cannot replace /")
        parent = self._lookup_canonical(parts[:-1])
        if not isinstance(parent, DirNode):
            raise PathError(f"parent is not a directory: {link_path}")
        if parts[-1] in parent.children:
            raise PathError(f"already exists: {link_path}")
        parent.children[parts[-1]] = SymlinkNode(target=target)
