"""Parse Huawei SmartAX display ont gemport output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    FSP,
    Location,
    OntId,
    cells,
    columns,
    counts,
    insert,
    lines,
    match,
    number,
    number_or_word,
    port,
    table,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_ont_gemport import (
        DisplayOntGemportResultWithNulls,
    )

GemPortId = Annotated[str, SchemaDoc("GEM port ID.")]


class GemPort(TypedDict, total=False):
    """Service and queue assignments."""

    t_cont_id: int
    service_type: str
    encrypt: str
    up_pq: int | str
    down_pq: int | str
    traffic_table_index: int


class Ont(TypedDict):
    """GEM ports and reported number of ports."""

    gem_ports: dict[GemPortId, GemPort]
    total: NotRequired[int]


class DisplayOntGemportResult(TypedDict):
    """GEM port information by PON port and ONT."""

    ports: dict[Location, dict[OntId, Ont]]


@register(
    OS.HUAWEI_SMARTAX,
    r"display ont gemport (?P<port>\d+) ontid (?P<ont>\d+)",
    doc_template="display ont gemport <port> ontid <ont>",
)
class DisplayOntGemportParser(
    BaseParser[DisplayOntGemportResult, "DisplayOntGemportResultWithNulls"]
):
    """Parse display ont gemport."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> DisplayOntGemportResult:
        """Read the reported ont gemport data."""
        rows = lines(output)
        if len(rows) < 4:
            raise ValueError(f"Incomplete GEM port table: {rows}")
        header = match(rf"F/S/P:\s*({FSP})\s+ONT ID:\s*(\d+)", rows[0])
        total = match(r"The number of GEM ports is:\s*(\S+)", rows[-1])
        rows = rows[1:-1]
        if rows[-2:] == [
            "Notes: Run the display traffic table ip command to query",
            "traffic table configuration",
        ]:
            rows = rows[:-2]
        data = table(
            rows,
            "GEM port T-CONT Service Encrypt Up Down Traffic",
            "ID ID type PQ PQ table index",
        )
        ports: dict[str, GemPort] = {}
        starts = [
            0,
            *(
                rows[0].index(label)
                for label in ("T-CONT", "Service", "Encrypt", "Up", "Down", "Traffic")
            ),
        ]
        for row in data:
            index, *settings = cells(row, starts)
            number(index, row)
            values = columns(
                row,
                settings,
                (
                    "t_cont_id",
                    "service_type",
                    "encrypt",
                    "up_pq",
                    "down_pq",
                    "traffic_table_index",
                ),
                t_cont_id=int,
                up_pq=number_or_word,
                down_pq=number_or_word,
                traffic_table_index=int,
            )
            insert(ports, index, cast(GemPort, values), row)
        ont = cast(Ont, dict(counts(total[0], total=total[1]), gem_ports=ports))
        return {"ports": {port(header[1]): {header[2]: ont}}}
