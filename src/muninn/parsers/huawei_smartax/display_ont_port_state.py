"""Parse Huawei SmartAX display ont port state output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    OntId,
    OntPortId,
    cells,
    columns,
    insert,
    lines,
    number,
    number_or_word,
    table,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_ont_port_state import (
        DisplayOntPortStateResultWithNulls,
    )


class EthernetPort(TypedDict, total=False):
    """Ethernet media, link and ring status."""

    port_type: str
    speed_mbps: int | str
    duplex: str
    link_state: str
    ring_status: str


class DisplayOntPortStateResult(TypedDict):
    """Ethernet ports by ONT and port ID."""

    onts: dict[OntId, dict[OntPortId, EthernetPort]]


@register(
    OS.HUAWEI_SMARTAX,
    r"display ont port state (?P<port>\d+) (?P<ont>\d+) eth-port",
    doc_template="display ont port state <port> <ont> eth-port",
)
class DisplayOntPortStateParser(
    BaseParser[DisplayOntPortStateResult, "DisplayOntPortStateResultWithNulls"]
):
    """Parse display ont port state."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> DisplayOntPortStateResult:
        """Read the reported ont port state data."""
        result = DisplayOntPortStateResult(onts={})
        rows = lines(output, aligned=True)
        data_rows = table(
            rows,
            "ONT-ID ONT ONT Speed(Mbps) Duplex LinkState RingStatus",
            "port-ID Port-type",
        )
        starts = [
            0,
            rows[1].index("port-ID"),
            rows[1].index("Port-type"),
            *(
                rows[0].index(label)
                for label in ("Speed", "Duplex", "LinkState", "RingStatus")
            ),
        ]
        for row in data_rows:
            ont, index, *values = cells(row, starts)
            number(ont, row)
            number(index, row)
            data = columns(
                row,
                values,
                ("port_type", "speed_mbps", "duplex", "link_state", "ring_status"),
                speed_mbps=number_or_word,
            )
            insert(
                result["onts"].setdefault(ont, {}),
                index,
                cast(EthernetPort, data),
                row,
            )
        return result
