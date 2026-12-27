"""Parse IOS-XE FED CPU interface queue counters."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import NUMBER
from ._fed_punt import report, table, values
from ._fields import add

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_cpu_interface import (
        ShowPlatformSoftwareFedCpuInterfaceResultWithNulls,
    )

QueueName = Annotated[str, SchemaDoc("CPU queue name.")]


class Queue(TypedDict, total=False):
    """Retrieval, drop, and blocking counts for one CPU queue."""

    retrieved: int
    dropped: int
    invalid: int
    hol_block: int


class ShowPlatformSoftwareFedCpuInterfaceResult(TypedDict):
    """FED CPU interface queue counters."""

    queues: dict[QueueName, Queue]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) cpu-interface",
    doc_template="show platform software fed switch <switch> cpu-interface",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) cpu-interface",
    doc_template="show platform software fed <mode> cpu-interface",
)
class ShowPlatformSoftwareFedCpuInterfaceParser(
    BaseParser[
        ShowPlatformSoftwareFedCpuInterfaceResult,
        "ShowPlatformSoftwareFedCpuInterfaceResultWithNulls",
    ]
):
    """Parse FED CPU interface queue counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedCpuInterfaceResult:
        """Read FED CPU interface queue counters."""
        lines = report(output)
        header = lines.expect(r"queue\s+retrieved\s+dropped\s+invalid\s+hol-block")
        result = ShowPlatformSoftwareFedCpuInterfaceResult(queues={})
        for row in table(
            lines,
            rf"(.+?)\s+(?P<retrieved>{NUMBER})\s+(?P<dropped>{NUMBER})"
            rf"\s+(?P<invalid>{NUMBER})\s+(?P<hol_block>{NUMBER})",
            name_end=header[0].index("retrieved"),
            starts=tuple(
                header[0].index(label)
                for label in ("retrieved", "dropped", "invalid", "hol-block")
            ),
        ):
            entry = cast(
                Queue, values(row, "retrieved", "dropped", "invalid", "hol_block")
            )
            add(result["queues"], row[1], entry, row[0])
        return result
