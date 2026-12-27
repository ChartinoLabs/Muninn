"""Parse IOS-XE FED port enable states."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_ifm import IfId, entry, table
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_port_summary import (
        ShowPlatformSoftwareFedPortSummaryResultWithNulls,
    )


class Port(TypedDict, total=False):
    """Port name and enable flag."""

    if_name: str
    port_enable: bool | str


class ShowPlatformSoftwareFedPortSummaryResult(TypedDict):
    """Port states by interface ID."""

    ports: dict[IfId, Port]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) port summary",
    doc_template="show platform software fed switch <switch> port summary",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) port summary",
    doc_template="show platform software fed <mode> port summary",
)
class ShowPlatformSoftwareFedPortSummaryParser(
    BaseParser[
        ShowPlatformSoftwareFedPortSummaryResult,
        "ShowPlatformSoftwareFedPortSummaryResultWithNulls",
    ]
):
    """Read FED port enable states."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedPortSummaryResult:
        """Parse port enable states."""
        _, rows = table(output, "if_id if_name port_enable")
        ports: dict[str, Port] = {}
        for line, values in rows:
            if not values[0].isdecimal():
                raise ValueError(f"Invalid port: {line}")
            add(
                ports,
                values[0],
                entry(Port, "if_name port_enable", values[1:], line),
                line,
            )
        return {"ports": ports}
