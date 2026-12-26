"""Parse IOS-XE 'show spanning-tree mst interface <interface>' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import (
    INTERFACE_ARGUMENT,
    INTERFACE_NAME,
    SEPARATOR_DASH_SPACE_RE,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._columns import MISSING, NUMBER
from ._fields import CELL
from ._security import table_fields
from ._switching import BpduCounts, detail_fields, vlan_lines
from ._timing import add, interface, present
from .show_spanning_tree_mst import MstInstanceNumber

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_spanning_tree_mst_interface import (
        ShowSpanningTreeMstInterfaceResultWithNulls,
    )


class MstInterfaceInstance(TypedDict, total=False):
    """Port status, settings, and VLAN mapping within one instance."""

    port_status: str
    edge_port: str
    portfast: str
    port_guard: str
    link_type: str
    bpdu_filter: str
    boundary: str
    bpdu_guard: str
    pvst_sim: str
    bpdu: BpduCounts
    role: str
    status: str
    cost: int
    priority: int
    port_number: int
    mapped_vlans: list[str]


class ShowSpanningTreeMstInterfaceResult(TypedDict):
    """MST instance details by interface and instance number."""

    interfaces: dict[InterfaceName, dict[MstInstanceNumber, MstInterfaceInstance]]


_SETTINGS = re.compile(
    r"(Edge port|Portfast|port guard|Link type|bpdu filter|"
    r"Boundary|bpdu guard|PVST Sim)"
    r"\s*:\s*([^:]*?)(?= (?:port guard|bpdu filter|bpdu guard)\s*:|$)"
)
_HEADING = "Instance Role Sts Cost Prio.Nbr Vlans mapped"
_ROW = re.compile(
    rf"(\d+) ({CELL}) ({CELL}) ({NUMBER}) "
    rf"(?:({NUMBER})\.({NUMBER})|{MISSING})(?: ({CELL}))?"
)


def _settings(entry: dict, line: str) -> None:
    if counts := re.fullmatch(rf"Bpdus sent ({NUMBER}), received ({NUMBER})", line):
        if bpdu := detail_fields(line, sent=counts[1], received=counts[2]):
            add(entry, "bpdu", bpdu, line)
        return
    rest = line
    while rest:
        match = _SETTINGS.match(rest)
        if not match:
            raise ValueError(f"Invalid MST port setting: {line}")
        if present(match[2]):
            key = match[1].lower().replace(" ", "_")
            add(entry, key, match[2], line)
        rest = rest[match.end() :].lstrip()


def _instances(header: str, rows: list[str]) -> dict[str, MstInterfaceInstance]:
    instances: dict[str, MstInterfaceInstance] = {}
    for line in rows:
        if SEPARATOR_DASH_SPACE_RE.fullmatch(line):
            continue
        # The compact layout has single spaces. In the aligned layout
        # use heading positions to retain blanks between reported values.
        if header == _HEADING:
            row = _ROW.fullmatch(" ".join(line.split()))
        else:
            fields = table_fields(line, header.removesuffix(" mapped"))
            row = _ROW.fullmatch(" ".join(value or "-" for value in fields))
        if not row:
            raise ValueError(f"Invalid MST instance: {line}")
        entry = detail_fields(
            line,
            {"role": row[2], "status": row[3]},
            cost=row[4],
            priority=row[5] or "",
            port_number=row[6] or "",
        )
        if row[7] and present(row[7]):
            if not re.fullmatch(r"\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*", row[7]):
                raise ValueError(f"Invalid MST VLANs: {line}")
            entry["mapped_vlans"] = row[7].split(",")
        add(instances, row[1], cast(MstInterfaceInstance, entry), line)
    if not instances:
        raise ValueError("Missing MST instance rows")
    return instances


@register(
    OS.CISCO_IOSXE,
    rf"show spanning-tree mst interface (?P<interface>(?!.*\|){INTERFACE_ARGUMENT})",
    doc_template="show spanning-tree mst interface <interface>",
)
class ShowSpanningTreeMstInterfaceParser(
    BaseParser[
        ShowSpanningTreeMstInterfaceResult,
        "ShowSpanningTreeMstInterfaceResultWithNulls",
    ]
):
    """Parse show spanning-tree mst interface <interface>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.STP, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSpanningTreeMstInterfaceResult:
        """Read the CLI output."""
        raw = vlan_lines(output)
        rows = [" ".join(line.split()) for line in raw]
        if not rows:
            raise ValueError("Missing MST interface")
        header = re.fullmatch(rf"({INTERFACE_NAME}) of MST(\d+) is (.+)", rows[0])
        if not header:
            raise ValueError(f"Invalid MST interface: {rows[0]}")
        split = rows.index(_HEADING) if _HEADING in rows else len(rows)
        details = detail_fields(rows[0], {"port_status": header[3]})
        for line in rows[1:split]:
            _settings(details, line)
        instances = (
            _instances(raw[split], raw[split + 1 :]) if split < len(rows) else {}
        )
        instances.setdefault(header[2], MstInterfaceInstance()).update(
            cast(MstInterfaceInstance, details)
        )
        return {"interfaces": {interface(header[1]): instances}}
