"""Parse Huawei SmartAX display service-port all output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    FSP,
    cells,
    columns,
    counts,
    insert,
    lines,
    match,
    port,
    table,
    without_legend,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_service_port_all import (
        DisplayServicePortAllResultWithNulls,
    )

ServiceIndex = Annotated[str, SchemaDoc("Service port index.")]


class Flow(TypedDict, total=False):
    """Switch-oriented flow parameters."""

    vlan_id: int
    vlan_attr: str
    port_type: str
    f_s_p: str
    vpi: int
    vci: int
    flow_type: str
    flow_para: str
    rx: str
    tx: str
    state: str


class DisplayServicePortAllResult(TypedDict):
    """Service port flows and reported totals."""

    service_ports: dict[ServiceIndex, Flow]
    total: NotRequired[int]
    up: NotRequired[int]
    down: NotRequired[int]


_KEYS = (
    "vlan_id",
    "vlan_attr",
    "port_type",
    "f_s_p",
    "vpi",
    "vci",
    "flow_type",
    "flow_para",
    "rx",
    "tx",
    "state",
)
_NOTE = (
    "Note : F--Frame, S--Slot, P--Port, "
    "VPI indicates ONT ID for PON, VCI indicates GEM index for GPON, "
    "v/e--vlan/encap, pritag--priority-tagged, "
    "ppp--pppoe, ip--ipoe, ip4--ipv4oe, ip6--ipv6oe, vxl--vxlan. "
    "When FLOW TYPE is plist, the value of FLOW PARA is a byte in "
    "hexadecimal format and indicates a priority list. Eight bits "
    "of its binary value indicate priorities 0-7 from the least "
    "significant bit to the most significant bit. Value 1 indicates "
    "that the priority is used. For example, if FLOW PARA is 0x23 and "
    "its binary format is 0010 0011, priorities 0, 1 and 5 are used"
)


@register(OS.HUAWEI_SMARTAX, "display service-port all")
class DisplayServicePortAllParser(
    BaseParser[DisplayServicePortAllResult, "DisplayServicePortAllResultWithNulls"]
):
    """Parse display service-port all."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayServicePortAllResult:
        """Read the reported service port all data."""
        rows = without_legend(lines(output, aligned=True), _NOTE)
        total = match(
            r"Total\s*:\s*(\S+)\s+\(Up/Down\s*:\s*(N/A|[^/\s]+)/(\S+)\)",
            rows.pop().strip(),
        )
        flows: dict[str, Flow] = {}
        data_rows = table(
            rows,
            "Switch-Oriented Flow List",
            "INDEX VLAN VLAN PORT F/ S/ P VPI VCI FLOW FLOW RX TX STATE",
            "ID ATTR TYPE TYPE PARA",
        )
        starts = [m.start() for m in re.finditer(r"\S+", rows[1])][-7:]
        for row in data_rows:
            found = match(rf"\s*(\d+)\s+(\S+\s+\S+\s+\S+)\s+({FSP})(.*)", row)
            tail = cells(found[4], [0, *(i - found.end(3) for i in starts[1:])])
            values = [*found[2].split(), port(found[3]), *tail]
            data = columns(row, values, _KEYS, vlan_id=int, vpi=int, vci=int)
            insert(flows, found[1], cast(Flow, data), row)
        summary = counts(total[0], total=total[1], up=total[2], down=total[3])
        return cast(DisplayServicePortAllResult, dict(service_ports=flows, **summary))
