"""Parser for 'show spanning-tree inconsistentports' command on IOS and IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER
from muninn.parsers.iosxe._command_output import command_body
from muninn.patterns import INTERFACE_NAME, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.ios.show_spanning_tree_inconsistentports import (
        ShowSpanningTreeInconsistentPortsResultWithNulls,
    )

_HEADER_RE = re.compile(r"^\s*Name\s+Interface\s+Inconsistency\s*$", re.IGNORECASE)
_NAME = r"^(?:(?P<group>G\d+):)?VLAN(?P<vlan>\d+)\s+"
_ROW_RE = re.compile(_NAME + r"(?P<interface>\S+)\s+(?P<inconsistency>.+?)\s*$")
_VLAN_ROW_RE = re.compile(
    _NAME + rf"(?P<interface>{INTERFACE_NAME})(?:\s+|(?=[A-Za-z]))(?P<inconsistency>.+)"
)
_COUNT_RE = re.compile(
    r"^Number of inconsistent ports \(segments\) in "
    rf"(?:the system\s*:\s*(\d+)|vlan (\d+)\s*:\s*({NUMBER}))\s*$",
    re.IGNORECASE,
)


GroupId = Annotated[str, SchemaDoc("Group prefix before the VLAN name, such as `G0`.")]


class ShowSpanningTreeInconsistentPortsResult(TypedDict):
    """Schema for 'show spanning-tree inconsistentports' parsed output."""

    vlans: NotRequired[dict[VlanId, dict[InterfaceName, str]]]
    groups: NotRequired[dict[GroupId, dict[VlanId, dict[InterfaceName, str]]]]
    vlan_id: NotRequired[str]
    inconsistent_count: NotRequired[int]


def _parse_row(
    line: str, result: ShowSpanningTreeInconsistentPortsResult, *, scoped: bool
) -> None:
    """Parse one inconsistent-port row into the vlans map."""
    match = (_VLAN_ROW_RE if scoped else _ROW_RE).match(line)
    if match is None and not scoped:
        # The original system-wide parser ignores unrelated lines.
        return
    if not match:
        raise ValueError(f"Invalid inconsistent port: {line}")
    vlan_id = str(int(match.group("vlan")))
    interface = canonical_interface_name(
        match.group("interface"), os=OS.CISCO_IOSXE if scoped else OS.CISCO_IOS
    )
    if group := match.group("group"):
        vlans = result.setdefault("groups", {}).setdefault(group, {})
    else:
        vlans = result.setdefault("vlans", {})
    ports = vlans.setdefault(vlan_id, {})
    if scoped and interface in ports:
        raise ValueError(f"Duplicate inconsistent port: {line}")
    ports[interface] = match.group("inconsistency").strip()


def _read_count(
    count: re.Match[str],
    result: ShowSpanningTreeInconsistentPortsResult,
    *,
    scoped: bool,
) -> None:
    if scoped and ("vlan_id" in result or "inconsistent_count" in result):
        raise ValueError(f"Duplicate inconsistent port count: {count[0]}")
    if count[2]:
        result["vlan_id"] = count[2]
    number = count[1] or count[3]
    if number.isdecimal():
        result["inconsistent_count"] = int(number)


@register(
    OS.CISCO_IOSXE,
    r"show spanning-tree vlan (?P<vlan>\d+) inconsistentports",
    doc_template="show spanning-tree vlan <vlan> inconsistentports",
)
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
            the inconsistent-port count printed in the CLI output.

        Raises:
            ValueError: If neither rows nor a footer are present.
        """
        result: ShowSpanningTreeInconsistentPortsResult = {}

        # Only the VLAN form has a VLAN-specific footer or echo. Preserve
        # the original parser's permissive handling of system-wide output.
        command = r"show spanning-tree vlan \d+ inconsistentports"
        scoped = bool(
            re.search(
                rf"^(?:\S+[>#]\s*)?{command}\s*$"
                r"|^\s*Number of inconsistent ports \(segments\) in vlan ",
                output.strip(),
                re.I | re.M,
            )
        )
        if scoped:
            output = re.sub(
                rf"(?m)^([ \t]*(?:G\d+:)?VLAN\d+[ \t]+{INTERFACE_NAME})"
                r"[ \t]*\n[ \t]+(?=\S)",
                r"\1 ",
                command_body(output, command),
            )
        for raw in output.splitlines():
            line = raw.strip() if scoped else raw
            if (
                not line.strip()
                or _HEADER_RE.match(line)
                or SEPARATOR_DASH_SPACE_RE.match(line)
            ):
                continue

            if count := _COUNT_RE.match(line):
                _read_count(count, result, scoped=scoped)
                continue

            _parse_row(line, result, scoped=scoped)

        if result.get("inconsistent_count") == 0 and "groups" not in result:
            result.setdefault("vlans", {})
        if not result:
            msg = "No inconsistent port data found"
            raise ValueError(msg)

        return result
