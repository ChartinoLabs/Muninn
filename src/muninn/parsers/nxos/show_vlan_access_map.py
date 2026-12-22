"""Parser for 'show vlan access-map' command on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_vlan_access_map import ShowVlanAccessMapResultWithNulls

AccessMapName = Annotated[str, SchemaDoc("VLAN access map name.")]
SequenceNumber = Annotated[str, SchemaDoc("Entry sequence number.")]


class AccessMapMatch(TypedDict):
    """Schema for a VLAN access-map sequence match/action."""

    access_map_action_value: str
    access_map_match_protocol: str
    access_map_match_protocol_value: str


class ShowVlanAccessMapResult(TypedDict):
    """Schema for 'show vlan access-map' parsed output."""

    access_maps: dict[AccessMapName, dict[SequenceNumber, AccessMapMatch]]


_MAP_PATTERN = re.compile(r"^Vlan\s+access-map\s+(?P<name>\S+)\s+(?P<seq>\d+)$", re.I)
_MATCH_PATTERN = re.compile(r"^match\s+(?P<protocol>\S+):\s*(?P<value>\S+)$", re.I)
_ACTION_PATTERN = re.compile(r"^action:\s+(?P<action>\S+)$", re.I)


def _parse_entry(lines: list[str]) -> AccessMapMatch:
    """Require both a match and an action in this sequence."""
    match = action = None
    for line in lines:
        if protocol := _MATCH_PATTERN.match(line):
            match = protocol
        elif value := _ACTION_PATTERN.match(line):
            action = value

    if match is None or action is None:
        msg = "Incomplete access-map output"
        raise ValueError(msg)
    return {
        "access_map_action_value": action["action"],
        "access_map_match_protocol": match["protocol"],
        "access_map_match_protocol_value": match["value"],
    }


@register(OS.CISCO_NXOS, "show vlan access-map")
class ShowVlanAccessMapParser(
    BaseParser[ShowVlanAccessMapResult, "ShowVlanAccessMapResultWithNulls"]
):
    """Parser for 'show vlan access-map' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.SWITCHING,
            ParserTag.VLAN,
        }
    )

    @classmethod
    def parse(cls, output: str) -> ShowVlanAccessMapResult:
        """Parse 'show vlan access-map' output.

        Args:
            output: Raw CLI output from 'show vlan access-map' command.

        Returns:
            Parsed access-map data.

        Raises:
            ValueError: If the output cannot be parsed.
        """
        access_maps: dict[str, dict[str, AccessMapMatch]] = {}
        header = None
        lines: list[str] = []
        for raw in output.splitlines():
            line = raw.strip()
            if current := _MAP_PATTERN.match(line):
                if header:
                    access_maps[header["name"]][header["seq"]] = _parse_entry(lines)
                header = current
                access_maps.setdefault(header["name"], {})
                lines.clear()
            elif header and line:
                lines.append(line)

        if header is None:
            msg = "Incomplete access-map output"
            raise ValueError(msg)
        access_maps[header["name"]][header["seq"]] = _parse_entry(lines)
        return {"access_maps": access_maps}
