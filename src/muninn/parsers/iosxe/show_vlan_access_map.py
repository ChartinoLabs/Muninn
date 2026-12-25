"""Parse IOS-XE 'show vlan access-map' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._switching import data_lines, reported
from muninn.registry import register
from muninn.schema import SchemaDoc, SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_vlan_access_map import ShowVlanAccessMapResultWithNulls


AccessMapName = Annotated[str, SchemaDoc("VLAN access map name.")]
MatchType = Annotated[str, SchemaDoc("Match clause type, such as ipv6 address.")]
_SEQUENCE = re.compile(r'Vlan access-map "([^"]+)"\s+(\d+)')


class AccessMapSequence(TypedDict):
    """Match clauses and action for one sequence."""

    match_clauses: NotRequired[dict[MatchType, list[str]]]
    action: NotRequired[str]


class ShowVlanAccessMapResult(TypedDict):
    """Parsed 'show vlan access-map' output."""

    access_maps: dict[AccessMapName, dict[SequenceNumber, AccessMapSequence]]


def _read_sequence(lines: list[str], i: int, entry: AccessMapSequence) -> int:
    if i < len(lines) and lines[i] == "Match clauses:":
        entry["match_clauses"] = {}
        i += 1
        while (
            i < len(lines)
            and lines[i] != "Action:"
            and not _SEQUENCE.fullmatch(lines[i])
        ):
            kind, sep, value = lines[i].partition(":")
            if not sep or not kind or not value.strip():
                raise ValueError(f"Invalid match clause: {lines[i]}")
            matches = entry["match_clauses"].setdefault(kind, [])
            if value.strip() in matches:
                raise ValueError(f"Repeated match clause: {lines[i]}")
            if reported(value.strip()):
                matches.append(value.strip())
            i += 1
    if i < len(lines) and lines[i] == "Action:":
        i += 1
        if i < len(lines) and not _SEQUENCE.fullmatch(lines[i]):
            if reported(lines[i]):
                entry["action"] = lines[i]
            i += 1
    return i


@register(OS.CISCO_IOSXE, "show vlan access-map")
class ShowVlanAccessMapParser(
    BaseParser[ShowVlanAccessMapResult, "ShowVlanAccessMapResultWithNulls"]
):
    """Parse 'show vlan access-map' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.VLAN, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVlanAccessMapResult:
        """Keep sequence numbers local to their access map."""
        maps: dict[str, dict[str, AccessMapSequence]] = {}
        lines = data_lines(output)
        i = 0
        while i < len(lines):
            match = _SEQUENCE.fullmatch(lines[i])
            if not match:
                raise ValueError(f"Invalid access map heading: {lines[i]}")
            sequences = maps.setdefault(match[1], {})
            if match[2] in sequences:
                raise ValueError(f"Duplicate access map sequence: {lines[i]}")
            entry = AccessMapSequence()
            sequences[match[2]] = entry
            i = _read_sequence(lines, i + 1, entry)
        if not maps:
            raise ValueError("No VLAN access maps found")
        return {"access_maps": maps}
