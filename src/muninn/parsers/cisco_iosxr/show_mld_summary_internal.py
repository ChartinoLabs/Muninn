"""Parse IOS-XR show mld [vrf <vrf>] summary internal."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import check_new, fields, interface_cells
from ._igp_lines import Lines
from ._system_tables import integers, table_row

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mld_summary_internal import ResultWithNulls


class Groups(TypedDict, total=False):
    """Group limits, parent, and timers for an MLD interface."""

    groups: int
    max_groups: int
    on: str
    parent: str
    last_query: str
    last_report: str
    igmp_r_uptime: str


class Result(TypedDict):
    """MLD limits and interface statistics."""

    robustness: NotRequired[int]
    group_interfaces: NotRequired[int]
    max_group_interfaces: NotRequired[int]
    supported_interfaces: NotRequired[int]
    unsupported_interfaces: NotRequired[int]
    enabled_interfaces: NotRequired[int]
    disabled_interfaces: NotRequired[int]
    mte_tuple_count: NotRequired[int]
    interfaces: dict[InterfaceName, Groups]


_COUNTS = (
    r"Robustness Value\s+(?P<n_robustness>\S+)",
    r"No\. of Group x Interfaces\s+(?P<n_group_interfaces>\S+)",
    r"Maximum number of Group x Interfaces\s+(?P<n_max_group_interfaces>\S+)",
    r"Supported Interfaces\s*:\s*(?P<n_supported_interfaces>\S+)",
    r"Unsupported Interfaces\s*:\s*(?P<n_unsupported_interfaces>\S+)",
    r"Enabled Interfaces\s*:\s*(?P<n_enabled_interfaces>\S+)",
    r"Disabled Interfaces\s*:\s*(?P<n_disabled_interfaces>\S+)",
    r"MTE tuple count\s*:\s*(?P<n_mte_tuple_count>\S+)",
)


def _sparse_columns(line: str, starts: list[int]) -> list[str]:
    """Allow a full interface column to touch the count, preserving empty cells."""
    tokens = line.split()
    if len(tokens) < 2:
        raise ValueError(line)
    for parts in interface_cells(line, *starts):
        if [part for part in parts if part] == tokens:
            return parts
        if (
            len(tokens) == 7
            and parts[0] + parts[1] == tokens[0]
            and parts[2:] == tokens[1:]
        ):
            return parts
    raise ValueError(line)


def _interface(line: str, starts: list[int]) -> tuple[str, Groups]:
    cells = line.split()
    if len(cells) != 8:
        cells = _sparse_columns(line, starts)
    name, count, maximum, on, parent, query, report, uptime = cells
    if not re.fullmatch(INTERFACE_NAME, name):
        raise ValueError(line)
    groups = Groups(**integers(line, groups=count, max_groups=maximum))
    for key, value in (
        ("on", on),
        ("parent", parent),
        ("last_query", query),
        ("last_report", report),
        ("igmp_r_uptime", uptime),
    ):
        if populated(value):
            groups[key] = value
    return canonical_interface_name(name, os=OS.CISCO_IOSXR), groups


@register(
    OS.CISCO_IOSXR,
    r"show mld(?: vrf (?P<vrf>[^\s|]+))? summary internal",
    doc_template="show mld [vrf <vrf>] summary internal",
)
class ShowMldSummaryInternalParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show mld [vrf <vrf>] summary internal."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        result = Result(interfaces={})
        while fields(result, lines.line, _COUNTS):
            lines.require(".+")
        header = lines.require(
            r"Interface\s+Number\s+Max #\s+On\s+Parent\s+Last\s+Last\s+IGMP R"
        )[0]
        starts = [
            m.start() for m in re.finditer(r"Number|Max|On|Parent|Last|IGMP", header)
        ]
        lines.require(r"Groups\s+Groups\s+query\s+Report\s+Uptime")
        while lines.line:
            line = table_row(lines, INTERFACE_NAME)
            name, groups = _interface(line, starts)
            check_new(result["interfaces"], name, line)
            result["interfaces"][name] = groups
        if not result["interfaces"]:
            raise ValueError("Missing MLD interfaces")
        return result
