"""Parse IOS-XE show rib client."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._columns import NUMBER, is_unset, output_lines
from ._fields import add

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_rib_client import ShowRibClientResultWithNulls

ClientHandle = Annotated[str, SchemaDoc("RIB client handle.")]


class RibClient(TypedDict):
    """Client name and walk queue counters."""

    name: NotRequired[str]
    walkq: NotRequired[int]
    walkq_by_owner: NotRequired[int]


class ShowRibClientResult(TypedDict):
    """RIB clients by handle, including clients with truncated names."""

    clients: dict[ClientHandle, RibClient]


_COUNTERS = re.compile(rf"\s*(\d+)(?:\s+({NUMBER}))?(?:\s+({NUMBER}))?")
_FULL_ROW = re.compile(rf"(.+?)\s+(\d+)\s+({NUMBER})\s+({NUMBER})")


def _cells(line: str, header: str, rows: deque[str]) -> tuple[str, str, str, str]:
    width = header.index("Handle")
    name = line[:width].strip()
    match = _COUNTERS.fullmatch(line, width)
    # Use aligned cells first so a numeric suffix in the name stays there.
    if (full := _FULL_ROW.fullmatch(line)) and (not match or full.start(3) <= width):
        if _COUNTERS.match(line, width) and full.start(2) >= header.index("WalkQ"):
            raise ValueError(f"Invalid RIB client: {line}")
        return full[1].strip(), full[2], full[3], full[4]
    if not match and (end := re.match(r"[^\s\d]+(?=\d)", line[width:])):
        name = line[: width + end.end()].strip()
        match = _COUNTERS.fullmatch(line, width + end.end())
    if not match and rows and len(line) >= width and _COUNTERS.fullmatch(rows[0]):
        name, line = line.strip(), rows.popleft()
        match = _COUNTERS.fullmatch(line)
    if not match or match.start(1) >= header.index("WalkQ"):
        raise ValueError(f"Invalid RIB client: {line}")
    handle, walkq, owner = match.groups("")
    # With only one counter its position distinguishes WalkQ from WalkQ by Owner.
    if not owner and match.start(2) >= header.rindex("WalkQ"):
        walkq, owner = "", walkq
    return name, handle, walkq, owner


@register(OS.CISCO_IOSXE, "show rib client")
class ShowRibClientParser(
    BaseParser[ShowRibClientResult, "ShowRibClientResultWithNulls"]
):
    """Parse the RIB client table on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowRibClientResult:
        """Read the last three columns separately from multiword client names."""
        rows = deque(output_lines(output, "rib client"))
        header = rows.popleft() if rows else ""
        if " ".join(header.split()) != "Client name Handle WalkQ WalkQ by Owner":
            raise ValueError(f"Expected RIB client header, got {header}")
        clients: dict[str, RibClient] = {}
        while rows:
            line = rows.popleft()
            name, handle, walkq, owner = _cells(line, header, rows)
            client = RibClient()
            if not is_unset(name):
                client["name"] = name
            if walkq.isdecimal():
                client["walkq"] = int(walkq)
            if owner.isdecimal():
                client["walkq_by_owner"] = int(owner)
            add(clients, handle, client, line)
        if not clients:
            raise ValueError("Missing RIB clients")
        return {"clients": clients}
