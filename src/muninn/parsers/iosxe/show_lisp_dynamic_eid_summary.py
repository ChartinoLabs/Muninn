"""Parse IOS-XE LISP dynamic-eid summary output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    counter_value,
    is_placeholder,
)
from muninn.parsers.iosxe._lisp_instances import (
    ADDRESS,
    EID_TABLE,
    INSTANCE,
    LOCATOR,
    ROUTER_INSTANCE,
    VLAN,
    DynamicName,
    Eid,
    InstanceId,
    RouterId,
    dynamic_tables,
    table_rows,
)
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_dynamic_eid_summary import (
        ShowLispDynamicEidSummaryResultWithNulls,
    )


class SummaryEntry(TypedDict):
    """One dynamic-EID summary row."""

    interface: NotRequired[str]
    uptime: NotRequired[str]
    last_packet: NotRequired[str]
    pending_ping_count: NotRequired[int]


class SummaryInstance(TypedDict):
    """Summary rows grouped by name and discovered EID."""

    vrfs: NotRequired[dict[VrfName, dict[DynamicName, dict[Eid, SummaryEntry]]]]
    dynamic_eids: NotRequired[dict[DynamicName, dict[Eid, SummaryEntry]]]


class ShowLispDynamicEidSummaryResult(TypedDict):
    """Dynamic-EID summaries by LISP router and instance ID."""

    routers: dict[RouterId, dict[InstanceId, SummaryInstance]]


_HEADER = "Dyn-EID Name Dynamic-EID Interface Uptime Last Pending"
_ROW = re.compile(rf"(\S+)\s+({ADDRESS})" + rf"\s+({CELL})" * 4)


def _row(match: re.Match[str]) -> SummaryEntry:
    entry = SummaryEntry()
    if not is_placeholder(match[3]):
        entry["interface"] = canonical_interface_name(match[3], os=OS.CISCO_IOSXE)
    if not is_placeholder(match[4]):
        entry["uptime"] = match[4]
    if not is_placeholder(match[5]):
        entry["last_packet"] = match[5]
    if (count := counter_value(match[6], match[0])) is not None:
        entry["pending_ping_count"] = count
    return entry


def _summary(lines: list[str]) -> dict[str, dict[str, SummaryEntry]]:
    mappings: dict[str, dict[str, SummaryEntry]] = {}
    while lines and re.fullmatch(r"\S = Dyn-EID learned by .+", lines[0]):
        lines.pop(0)
    if [" ".join(line.split()) for line in lines[:2]] != [_HEADER, "Packet Ping Count"]:
        raise ValueError(f"Invalid dynamic-EID columns: {lines[:2]}")
    width = lines[0].index("Dynamic-EID")
    for line in table_rows(lines[0], lines[2:]):
        if " " not in line[:width] and len(line.split()) == 5:
            line = line[:width] + " " + line[width:]
        if not (match := _ROW.fullmatch(line)):
            raise ValueError(f"Invalid dynamic-EID row: {line}")
        add(mappings.setdefault(match[1], {}), match[2], _row(match), line)
    return mappings


@register(
    OS.CISCO_IOSXE,
    rf"show lisp {ROUTER_INSTANCE} dynamic-eid summary",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> dynamic-eid summary",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp {LOCATOR} {INSTANCE} dynamic-eid summary",
    doc_template=(
        "show lisp locator-table <locator-table> instance-id"
        " <instance-id> dynamic-eid summary"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp {EID_TABLE} dynamic-eid summary",
    doc_template="show lisp eid-table [vrf] <eid-table> dynamic-eid summary",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp {VLAN} dynamic-eid summary",
    doc_template="show lisp eid-table vlan <vlan> dynamic-eid summary",
)
class ShowLispDynamicEidSummaryParser(
    BaseParser[
        ShowLispDynamicEidSummaryResult, "ShowLispDynamicEidSummaryResultWithNulls"
    ]
):
    """Parse LISP dynamic-eid summary reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispDynamicEidSummaryResult:
        """Preserve instances whose summary contains only column headings."""
        result = ShowLispDynamicEidSummaryResult(routers={})
        for router, iid, vrf, lines in dynamic_tables(output, "Summary"):
            instance = result["routers"].setdefault(router, {}).setdefault(iid, {})
            if vrf:
                add(
                    instance.setdefault("vrfs", {}),
                    vrf,
                    _summary(lines),
                    f"IID {iid}, VRF {vrf}",
                )
            elif "dynamic_eids" in instance:
                raise ValueError(f"Duplicate summary for IID {iid}")
            else:
                instance["dynamic_eids"] = _summary(lines)
        return result
