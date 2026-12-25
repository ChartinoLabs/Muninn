"""Parse IOS-XE 'show ethernet ring <ring> brief' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._timing import add, lines, present, table

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ethernet_ring_brief import (
        ShowEthernetRingBriefResultWithNulls,
    )


RingName = Annotated[str, SchemaDoc("Ethernet ring name.")]
InstanceId = Annotated[str, SchemaDoc("Ethernet ring instance number.")]


class RingInstance(TypedDict):
    """Ring node and flags in each populated port column."""

    node_type: NotRequired[str]
    node_state: NotRequired[str]
    port0: NotRequired[list[str]]
    port1: NotRequired[list[str]]


class ShowEthernetRingBriefResult(TypedDict):
    """Instances by ring name and instance number."""

    rings: dict[RingName, dict[InstanceId, RingInstance]]


_LEGEND = {
    "R: Interface is the RPL-link",
    "F: Interface is faulty",
    "B: Interface is blocked",
    "FS: Local forced switch",
    "MS: Local manual switch",
}


# The Force Switch row starts the Port0 flags one column early.
_HEADINGS = ("RingName", "Inst", "NodeType", "NodeState", " Port0", " Port1")


def _instance(line: str, fields: list[str]) -> tuple[str, str, RingInstance]:
    ring, instance, node_type, state, port0, port1 = fields
    if not instance.isdecimal() or not present(ring) or " " in ring:
        raise ValueError(f"Invalid ring instance: {line}")
    entry = RingInstance()
    if present(node_type):
        entry["node_type"] = node_type
    if present(state):
        entry["node_state"] = state
    for key, flags in (("port0", port0), ("port1", port1)):
        if not present(flags):
            continue
        if not re.fullmatch(r"\w+(?:,\w+)*", flags):
            raise ValueError(f"Invalid ring port flags: {line}")
        entry[key] = flags.split(",")
    return ring, instance, entry


@register(
    OS.CISCO_IOSXE,
    r"show ethernet ring (?P<ring>[^\s|]+) brief",
    doc_template="show ethernet ring <ring> brief",
)
class ShowEthernetRingBriefParser(
    BaseParser[ShowEthernetRingBriefResult, "ShowEthernetRingBriefResultWithNulls"]
):
    """Parse show ethernet ring <ring> brief."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.REDUNDANCY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowEthernetRingBriefResult:
        """Read the reported ethernet ring <ring> brief data."""
        rings: dict[str, dict[str, RingInstance]] = {}
        rows = lines(output, r"show ethernet ring [^\s|]+ brief", aligned=True)
        data = [row for row in rows if row.strip() not in _LEGEND]
        for line, fields in table(data, _HEADINGS, second_id=r"\d+"):
            ring, instance, entry = _instance(line, fields)
            add(rings.setdefault(ring, {}), instance, entry, line)
        if not rings:
            raise ValueError("Missing ring instances")
        return {"rings": rings}
