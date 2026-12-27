"""Parse IOS-XE FED local port mappings."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_ifm import entry, table
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_ifm_mappings_lpn import (
        ShowPlatformSoftwareFedIfmMappingsLpnResultWithNulls,
    )

Lpn = Annotated[str, SchemaDoc("Local port number.")]


class Port(TypedDict, total=False):
    """Hardware port and interface associated with an LPN."""

    asic: int
    port: int
    interface: str
    if_id: str
    active: bool | str


class ShowPlatformSoftwareFedIfmMappingsLpnResult(TypedDict):
    """Local port mappings by LPN."""

    lpns: dict[Lpn, Port]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ifm mappings lpn",
    doc_template="show platform software fed switch <switch> ifm mappings lpn",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ifm mappings lpn",
    doc_template="show platform software fed <mode> ifm mappings lpn",
)
class ShowPlatformSoftwareFedIfmMappingsLpnParser(
    BaseParser[
        ShowPlatformSoftwareFedIfmMappingsLpnResult,
        "ShowPlatformSoftwareFedIfmMappingsLpnResultWithNulls",
    ]
):
    """Read FED local port mappings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedIfmMappingsLpnResult:
        """Parse local port mappings."""
        _, rows = table(output, "LPN ASIC Port Interface IF_ID Active")
        ports: dict[str, Port] = {}
        for line, values in rows:
            if not values[0].isdecimal():
                raise ValueError(f"Invalid local port number: {line}")
            port = entry(Port, "asic port interface if_id active", values[1:], line)
            add(ports, values[0], port, line)
        return {"lpns": ports}
