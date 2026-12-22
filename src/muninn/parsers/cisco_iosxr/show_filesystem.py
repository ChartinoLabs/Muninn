"""Parser for 'show filesystem location all' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_filesystem import ShowFilesystemResultWithNulls

FileSystemPrefix = Annotated[str, SchemaDoc("File system prefix or mount path.")]
NodeLocation = Annotated[str, SchemaDoc("Node location.")]


class FileSystem(TypedDict):
    """Schema for one file system on a node."""

    size_bytes: int
    free_bytes: int
    type: str
    flags: str


class NodeFileSystems(TypedDict):
    """Schema for one node's file systems, keyed by prefix."""

    filesystems: NotRequired[dict[FileSystemPrefix, FileSystem]]


class ShowFilesystemResult(TypedDict):
    """Schema for 'show filesystem location all' parsed output."""

    nodes: dict[NodeLocation, NodeFileSystems]


_NODE_RE = re.compile(r"^node:\s+(?P<node>\S+)$")
_ROW_RE = re.compile(
    r"^(?P<size>\d+)\s+(?P<free>\d+)\s+(?P<type>\S+)\s+(?P<flags>\S+)\s+(?P<prefix>\S+)$"
)


@register(OS.CISCO_IOSXR, "show filesystem location all")
class ShowFilesystemParser(
    BaseParser[ShowFilesystemResult, "ShowFilesystemResultWithNulls"]
):
    """Parser for 'show filesystem location all' on Cisco IOS-XR.

    Returns each node's file systems keyed by prefix (``harddisk:``,
    ``disk0:``, ``/misc/config``, ...) with size and free space in bytes,
    type and flags.

    Example output::

         node:  node0_RP0_CPU0
        ------------------------------------------------------------------
        File Systems:

              Size(b)      Free(b)        Type  Flags  Prefixes
           3962216448   3500199936  flash-disk     rw  disk0:
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowFilesystemResult:
        """Parse 'show filesystem location all' output on Cisco IOS-XR.

        Args:
            output: Raw CLI output from command.

        Returns:
            File systems keyed by prefix, grouped by node.

        Raises:
            ValueError: If no file system rows are found.
        """
        nodes: dict[str, NodeFileSystems] = {}
        node: NodeFileSystems | None = None
        for line in map(str.strip, output.splitlines()):
            if (match := _NODE_RE.match(line)) is not None:
                node = nodes.setdefault(match["node"], {})
            elif node is not None and line == "File Systems:":
                node.setdefault("filesystems", {})
            elif node is not None and (match := _ROW_RE.match(line)) is not None:
                node.setdefault("filesystems", {})[match["prefix"]] = {
                    "size_bytes": int(match["size"]),
                    "free_bytes": int(match["free"]),
                    "type": match["type"],
                    "flags": match["flags"],
                }
        if not any(n.get("filesystems") for n in nodes.values()):
            msg = "No file systems found in output"
            raise ValueError(msg)
        return {"nodes": nodes}
