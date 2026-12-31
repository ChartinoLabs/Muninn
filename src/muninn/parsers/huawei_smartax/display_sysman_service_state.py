"""Parse Huawei SmartAX display sysman service state output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import unwrap_names
from muninn.parsers.huawei_smartax._smartax_fields import (
    cells,
    columns,
    insert,
    lines,
    table,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_sysman_service_state import (
        DisplaySysmanServiceStateResultWithNulls,
    )

ServiceName = Annotated[str, SchemaDoc("Network service name.")]


class Service(TypedDict, total=False):
    """Network service port and state."""

    port: int
    state: str


class DisplaySysmanServiceStateResult(TypedDict):
    """Network service states by service name."""

    services: dict[ServiceName, Service]


@register(OS.HUAWEI_SMARTAX, "display sysman service state")
class DisplaySysmanServiceStateParser(
    BaseParser[
        DisplaySysmanServiceStateResult, "DisplaySysmanServiceStateResultWithNulls"
    ]
):
    """Parse display sysman service state."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> DisplaySysmanServiceStateResult:
        """Read the reported sysman service state data."""
        services: dict[str, Service] = {}
        rows = lines(output, aligned=True)
        data = table(rows, "Network service Port State")
        starts = [0, rows[0].index("Port"), rows[0].index("State")]
        for row in unwrap_names(data):
            name, *values = cells(row, starts)
            if not any(values):
                raise ValueError(f"Missing service columns: {row}")
            service = columns(row, values, ("port", "state"), port=int)
            insert(services, name, cast(Service, service), row)
        return {"services": services}
