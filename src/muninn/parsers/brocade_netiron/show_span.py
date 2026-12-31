"""Parse Brocade NetIron 'show span' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.brocade_netiron._netiron_fields import (
    MISSING,
    blocks,
    cells,
    heading,
    insert,
    lines,
    match,
    port,
)
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.brocade_netiron.show_span import (
        ShowSpanResultWithNulls,
    )


InstanceId = Annotated[str, SchemaDoc("Spanning tree instance number.")]


class Bridge(TypedDict, total=False):
    """STP bridge timers and topology changes."""

    identifier: str
    max_age_seconds: int
    hello_seconds: int
    forward_delay_seconds: int
    hold_time_seconds: int
    last_topology_change_seconds: int
    topology_changes: int


class Root(TypedDict, total=False):
    """Root bridge and designated bridge parameters."""

    identifier: str
    path_cost: int
    designated_bridge: str
    root_port: str
    max_age_seconds: int
    hello_seconds: int
    forward_delay_seconds: int


class SpanPort(TypedDict, total=False):
    """STP parameters on a participating port."""

    priority: int
    path_cost: int
    state: str
    designated_cost: int
    designated_root: str
    designated_bridge: str


class Instance(TypedDict):
    """Bridge, root, and port tables."""

    bridge: Bridge
    root: Root
    ports: dict[InterfaceName, SpanPort]


class ShowSpanResult(TypedDict):
    """Spanning trees by VLAN and instance ID."""

    vlans: dict[VlanId, dict[InstanceId, Instance]]


def _instance(rows: list[str]) -> Instance:
    if not rows:
        raise ValueError("Missing STP tables")
    match(SEPARATOR_DASH, rows[0])
    data = heading(
        rows[1:],
        "STP Bridge Parameters:",
        "Bridge Bridge Bridge Bridge Hold LastTopology Topology",
        "Identifier MaxAge Hello FwdDly Time Change Change",
        "hex sec sec sec sec sec cnt",
    )
    b = match(r"([\da-fA-F]+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", data[0])
    timers = ("max_age_seconds", "hello_seconds", "forward_delay_seconds")
    keys = (
        *timers,
        "hold_time_seconds",
        "last_topology_change_seconds",
        "topology_changes",
    )
    bridge = cast(
        Bridge, cells(data[0], ("identifier", *keys), b.groups(), numbers=keys)
    )
    data = heading(
        data[1:],
        "RootBridge RootPath DesignatedBridge Root Max Hel Fwd",
        "Identifier Cost Identifier Port Age lo Dly",
        "hex hex sec sec sec",
    )
    identifier = rf"([\da-fA-F]+|{MISSING})"
    r = match(
        rf"{identifier}\s+(\S+)\s+{identifier}\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)",
        data[0],
    )
    root = cast(
        Root,
        cells(
            data[0],
            ("identifier", "path_cost", "designated_bridge", "root_port", *timers),
            r.groups(),
            numbers=("path_cost", *timers),
        ),
    )
    if "root_port" in root:
        root["root_port"] = port(root["root_port"])
    instance = Instance(bridge=bridge, root=root, ports={})
    for row in heading(
        data[1:],
        "STP Port Parameters:",
        "Port Prio Path State Designat- Designated Designated",
        "Num rity Cost ed Cost Root Bridge",
    ):
        p = match(
            rf"(\d+/\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+{identifier}(?:\s+{identifier})?",
            row,
        )
        entry = cast(
            SpanPort,
            cells(
                row,
                (
                    "priority",
                    "path_cost",
                    "state",
                    "designated_cost",
                    "designated_root",
                    "designated_bridge",
                ),
                p.groups()[1:],
                numbers=("priority", "path_cost", "designated_cost"),
            ),
        )
        insert(instance["ports"], port(p[1]), entry, row)
    return instance


@register(OS.BROCADE_NETIRON, "show span")
class ShowSpanParser(BaseParser[ShowSpanResult, "ShowSpanResultWithNulls"]):
    """Parse 'show span'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.STP, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSpanResult:
        """Parse the output of 'show span'."""
        result = ShowSpanResult(vlans={})
        for label, rows in blocks(
            lines(output, cls.command), r"VLAN (\d+) - STP instance (\d+)"
        ):
            insert(
                result["vlans"].setdefault(label[1], {}),
                label[2],
                _instance(rows),
                label[0],
            )
        return result
