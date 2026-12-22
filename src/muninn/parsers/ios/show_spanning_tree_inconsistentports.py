"""Parser for 'show spanning-tree inconsistentports' command on IOS and IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.ios.show_spanning_tree_inconsistentports import (
        ShowSpanningTreeInconsistentPortsResultWithNulls,
    )

_HEADER_RE = re.compile(r"^\s*Name\s+Interface\s+Inconsistency\s*$", re.IGNORECASE)
_ROW_RE = re.compile(
    r"^(?:(?P<group>G\d+):)?VLAN(?P<vlan>\d+)\s+(?P<interface>\S+)\s+(?P<inconsistency>.+?)\s*$"
)
_COUNT_RE = re.compile(
    r"^Number of inconsistent ports \(segments\) in the system\s*:\s*"
    r"(?P<count>\d+)\s*$",
    re.IGNORECASE,
)


GroupId = Annotated[str, SchemaDoc("Group prefix before the VLAN name, such as `G0`.")]


class ShowSpanningTreeInconsistentPortsResult(TypedDict):
    """Schema for 'show spanning-tree inconsistentports' parsed output."""

    vlans: NotRequired[dict[VlanId, dict[InterfaceName, str]]]
    groups: NotRequired[dict[GroupId, dict[VlanId, dict[InterfaceName, str]]]]
    inconsistent_count: NotRequired[int]


def _try_row(line: str, result: ShowSpanningTreeInconsistentPortsResult) -> bool:
    """Attempt to parse one inconsistent-port row into the vlans map."""
    match = _ROW_RE.match(line)
    if match is None:
        return False
    vlan_id = str(int(match.group("vlan")))
    interface = canonical_interface_name(match.group("interface"), os=OS.CISCO_IOS)
    if group := match.group("group"):
        vlans = result.setdefault("groups", {}).setdefault(group, {})
    else:
        vlans = result.setdefault("vlans", {})
    vlans.setdefault(vlan_id, {})[interface] = match.group("inconsistency").strip()
    return True


@register(OS.CISCO_IOSXE, "show spanning-tree inconsistentports")
@register(OS.CISCO_IOS, "show spanning-tree inconsistentports")
class ShowSpanningTreeInconsistentPortsParser(
    BaseParser[
        ShowSpanningTreeInconsistentPortsResult,
        "ShowSpanningTreeInconsistentPortsResultWithNulls",
    ]
):
    """Parser for 'show spanning-tree inconsistentports' on IOS and IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.STP,
            ParserTag.SWITCHING,
        }
    )

    @classmethod
    def parse(cls, output: str) -> ShowSpanningTreeInconsistentPortsResult:
        """Parse 'show spanning-tree inconsistentports' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Mapping of VLAN ID to interface-to-inconsistency-state map, plus
            the device-reported total inconsistent-port count.

        Raises:
            ValueError: If neither rows nor a footer are present.
        """
        result: ShowSpanningTreeInconsistentPortsResult = {}

        for line in output.splitlines():
            if (
                not line.strip()
                or _HEADER_RE.match(line)
                or SEPARATOR_DASH_SPACE_RE.match(line)
            ):
                continue

            count_match = _COUNT_RE.match(line)
            if count_match:
                result["inconsistent_count"] = int(count_match.group("count"))
                continue

            _try_row(line, result)

        if result.get("inconsistent_count") == 0 and "groups" not in result:
            result.setdefault("vlans", {})
        if not result:
            msg = "No inconsistent port data found"
            raise ValueError(msg)

        return result
