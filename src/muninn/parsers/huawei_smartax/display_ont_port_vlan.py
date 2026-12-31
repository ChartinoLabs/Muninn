"""Parse Huawei SmartAX display ont port vlan output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    OntPortId,
    PortType,
    cells,
    columns,
    fields,
    lines,
    number_or_word,
    present,
    table,
    without_legend,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_ont_port_vlan import (
        DisplayOntPortVlanResultWithNulls,
    )


class VlanRule(TypedDict, total=False):
    """Customer and service VLAN attributes."""

    c_vlan: int | str
    c_pri: int | str
    eth_type: str
    vlan_type: str
    s_vlan: int | str
    s_pri: int | str
    s_pri_policy: str


class DisplayOntPortVlanResult(TypedDict):
    """VLAN mappings by port type and ID, with optional native settings."""

    ports: dict[PortType, dict[OntPortId, list[VlanRule]]]
    native_vlan: NotRequired[int]
    default_priority: NotRequired[int]
    downstream_mode: NotRequired[str]
    mismatch_policy: NotRequired[str]


_BY_PORT = "Port Port C-VLAN C-PRI ETH-type VLAN-type S-VLAN S-PRI S-PRI"
_BY_VLAN = "C-VLAN C-PRI ETH-type VLAN-type Port Port S-VLAN S-PRI S-PRI"
_SETTINGS = {
    "Native VLAN": "native_vlan",
    "Default priority": "default_priority",
    "Downstream mode": "downstream_mode",
    "Mismatch policy": "mismatch_policy",
}
_NOTE = (
    "Notes: IPoE indicates IPv4-IPoE, * indicates transparent attribute of "
    "the vlan, In the Ethernet encapsulation list, the hexadecimal digits "
    "indicate the user-defined Ethernet encapsulation type"
)


def _add_rule(
    result: DisplayOntPortVlanResult, row: str, by_port: bool, starts: list[int]
) -> None:
    parts = cells(row, starts)
    if not by_port:
        parts = parts[4:6] + parts[:4] + parts[6:]
    kind, index, *rest = parts
    if not index.isdecimal() or not present(kind):
        raise ValueError(f"Invalid VLAN port: {row}")
    data = columns(
        row,
        rest,
        ("c_vlan", "c_pri", "eth_type", "vlan_type", "s_vlan", "s_pri", "s_pri_policy"),
        c_vlan=number_or_word,
        c_pri=number_or_word,
        s_vlan=number_or_word,
        s_pri=number_or_word,
    )
    rules = result["ports"].setdefault(kind, {}).setdefault(index, [])
    if data in rules:
        raise ValueError(f"Duplicate VLAN rule: {row}")
    rules.append(cast(VlanRule, data))


@register(
    OS.HUAWEI_SMARTAX,
    r"display ont port vlan (?P<port>\d+) (?P<ont>\d+) byport eth (?P<port_id>\d+)",
    doc_template="display ont port vlan <port> <ont> byport eth <port-id>",
)
@register(
    OS.HUAWEI_SMARTAX,
    r"display ont port vlan (?P<port>\d+) (?P<ont>\d+) byvlan (?P<vlan>\d+)",
    doc_template="display ont port vlan <port> <ont> byvlan <vlan>",
)
class DisplayOntPortVlanParser(
    BaseParser[DisplayOntPortVlanResult, "DisplayOntPortVlanResultWithNulls"]
):
    """Parse display ont port vlan."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VLAN, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayOntPortVlanResult:
        """Read the reported ont port vlan data."""
        rows = without_legend(lines(output, aligned=True), _NOTE)
        by_port = rows[0].lstrip().startswith("Port ")
        start = next((i for i, row in enumerate(rows) if ":" in row), len(rows))
        settings = fields(
            rows[start:], _SETTINGS, native_vlan=int, default_priority=int
        )
        result = cast(DisplayOntPortVlanResult, dict(settings, ports={}))
        starts = [m.start() for m in re.finditer(r"\S+", rows[0])]
        for row in table(
            rows[:start], _BY_PORT if by_port else _BY_VLAN, "type ID POLICY"
        ):
            _add_rule(result, row, by_port, starts)
        return result
