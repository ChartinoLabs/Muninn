"""Parse IOS-XE 'show cef interface policy-statistics' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, blocks, cli_lines
from ._mpls import NUMBER
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cef_interface_policy_statistics import (
        ShowCefInterfacePolicyStatisticsResultWithNulls,
    )


PolicyIndex = Annotated[str, SchemaDoc("Policy accounting index.")]
Direction = Annotated[str, SchemaDoc("Accounting direction.")]


class Counters(TypedDict):
    """Traffic for one accounting index."""

    packets: NotRequired[int]
    bytes: NotRequired[int]


class Accounting(TypedDict):
    """Protocol and status with optional traffic counters."""

    protocol: str
    status: str
    indices: NotRequired[dict[PolicyIndex, Counters]]


class Interface(TypedDict):
    """Interface and corresponding hardware identifiers."""

    state: str
    if_number: NotRequired[int]
    fast_if_number: NotRequired[int]
    firstsw_if_number: NotRequired[int]
    policy_accounting: NotRequired[dict[Direction, Accounting]]


class ShowCefInterfacePolicyStatisticsResult(TypedDict):
    """CEF policies grouped by interface."""

    interfaces: dict[InterfaceName, Interface]


def _accounting(lines: Lines, header: re.Match[str]) -> Accounting:
    entry = Accounting(protocol=header[1], status=header[3])
    if columns := lines.take(r"Index\s+Packets\s+Bytes"):
        indices: dict[str, Counters] = {}
        while row := lines.take(rf"(\d+)\s+{NUMBER}(?:\s+{NUMBER})?"):
            counters = Counters()
            # The header and rows are right-aligned on the index.
            packets, byte_count = row[2], row[3]
            if row[3] is None and row.end(2) - row.end(1) > columns[0].index(
                "Bytes"
            ) - len("Index"):
                packets, byte_count = None, packets
            if packets:
                counters["packets"] = int(packets)
            if byte_count:
                counters["bytes"] = int(byte_count)
            add(indices, row[1], counters, row[0])
        if not indices:
            raise ValueError(
                f"Missing policy counters before: {lines.next_line or 'end of output'}"
            )
        entry["indices"] = indices
    return entry


def _interface(header: re.Match[str], lines: Lines) -> Interface:
    entry = Interface(state=header[2])
    if header[3]:
        entry["if_number"] = int(header[3])
    if (fast := lines.number(r"Corresponding hwidb fast_if_number (.+)")) is not None:
        entry["fast_if_number"] = fast
    if (
        first := lines.number(r"Corresponding hwidb firstsw->if_number (.+)")
    ) is not None:
        entry["firstsw_if_number"] = first
    while policy := lines.take(r"(\S+) based Policy accounting on (\S+) is (.+)"):
        add(
            entry.setdefault("policy_accounting", {}),
            policy[2],
            _accounting(lines, policy),
            policy[0],
        )
    lines.finish()
    return entry


@register(
    OS.CISCO_IOSXE,
    rf"show cef interface (?P<interface>{INTERFACE_ARGUMENT})"
    r" policy-statistics(?: (?P<direction>[^\s|]+))?",
    doc_template="show cef interface <interface> policy-statistics [<direction>]",
)
@register(OS.CISCO_IOSXE, "show cef interface policy-statistics")
class ShowCefInterfacePolicyStatisticsParser(
    BaseParser[
        ShowCefInterfacePolicyStatisticsResult,
        "ShowCefInterfacePolicyStatisticsResultWithNulls",
    ]
):
    """Read CEF interface state and policy accounting by direction."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCefInterfacePolicyStatisticsResult:
        """Read CEF interface state and policy accounting by direction."""
        interfaces: dict[str, Interface] = {}
        pattern = rf"({INTERFACE_NAME}) is (.+) \(if_number {NUMBER}\)"
        for header, body in blocks(cli_lines(output), pattern):
            name = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
            add(interfaces, name, _interface(header, Lines("\n".join(body))), header[0])
        if not interfaces:
            raise ValueError("Missing CEF interface")
        return {"interfaces": interfaces}
