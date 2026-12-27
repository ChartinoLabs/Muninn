"""Parse IOS-XE FED exception counters."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    TypedDict,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_asic import MODE, SWITCH, readings, rows, table
from muninn.parsers.iosxe._fed_ifm import entry
from muninn.parsers.iosxe._fields import (
    add,
    blocks,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_drops_exceptions import (  # noqa: E501
        ShowFedAsicDropsExceptionsResultWithNulls,
    )


InstanceId = Annotated[str, SchemaDoc("ASIC instance number.")]
ExceptionName = Annotated[str, SchemaDoc("Exception name.")]


class Counts(TypedDict, total=False):
    """Exception counter readings."""

    prev: int
    current: int
    delta: int


class Instance(TypedDict):
    """ASIC and core for this set of counters."""

    asic: int
    core: int
    exceptions: dict[ExceptionName, Counts]


class ShowFedAsicDropsExceptionsResult(TypedDict):
    """Exceptions by ASIC instance."""

    instances: dict[InstanceId, Instance]


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"fwd-asic drops exceptions",
    doc_template=(
        "show platform hardware fed switch <switch> fwd-asic drops exceptions"
    ),
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"fwd-asic drops exceptions",
    doc_template="show platform hardware fed <mode> fwd-asic drops exceptions",
)
class ShowFedAsicDropsExceptionsParser(
    BaseParser[
        ShowFedAsicDropsExceptionsResult, "ShowFedAsicDropsExceptionsResultWithNulls"
    ]
):
    """Parse FED exception counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowFedAsicDropsExceptionsResult:
        """Read exception counters."""
        instances: dict[str, Instance] = {}
        pattern = r"\*+EXCEPTION STATS ASIC INSTANCE (\d+) \(asic/core (\d+)/(\d+)\)\*+"
        for header, body in blocks(rows(output), pattern):
            counts: dict[str, Counts] = {}
            for line in table(body, "Asic/core | NAME | prev | current | delta"):
                row = re.fullmatch(r"(\d+)\s+(\d+)\s+(\S+)\s+(.+)", line)
                if not row or row.groups()[:2] != (header[2], header[3]):
                    raise ValueError(f"Invalid exception row: {line}")
                add(
                    counts,
                    row[3],
                    entry(
                        Counts,
                        "prev current delta",
                        readings(line, row.start(4), (53, 64, 76), left=True),
                        line,
                    ),
                    line,
                )
            instance = Instance(
                asic=int(header[2]), core=int(header[3]), exceptions=counts
            )
            add(instances, header[1], instance, header[0])
        if not instances:
            raise ValueError("Missing exception counters")
        return {"instances": instances}
