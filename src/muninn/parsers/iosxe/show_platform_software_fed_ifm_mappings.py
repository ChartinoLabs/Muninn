"""Parse IOS-XE FED IFM hardware mappings."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_ifm import entry, interface_name, table
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_ifm_mappings import (
        ShowPlatformSoftwareFedIfmMappingsResultWithNulls,
    )


class Mapping(TypedDict, total=False):
    """Hardware coordinates and state of one interface."""

    if_id: str
    inst: int
    asic: int
    core: int
    ifg_id: int
    port: int
    sub_port: int
    mac: int
    first_serdes: int
    last_serdes: int
    cntx: int
    lpn: int
    gpn: int
    type: str
    active: bool | str


class ShowPlatformSoftwareFedIfmMappingsResult(TypedDict):
    """Hardware mappings indexed by interface name."""

    interfaces: dict[InterfaceName, Mapping]


_COMPACT = "Interface IF_ID Inst Asic Core Port SubPort Mac Cntx LPN GPN Type Active"
_EXTENDED = (
    "Interface IF_ID Inst Asic Core IFG_ID Port SubPort Mac First Serdes "
    "Last Serdes Cntx LPN GPN Type Active"
)
_LAYOUTS = {
    _COMPACT: "if_id inst asic core port sub_port mac cntx lpn gpn type active",
    _EXTENDED: "if_id inst asic core ifg_id port sub_port mac first_serdes "
    "last_serdes cntx lpn gpn type active",
}


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ifm mappings",
    doc_template="show platform software fed switch <switch> ifm mappings",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ifm mappings",
    doc_template="show platform software fed <mode> ifm mappings",
)
class ShowPlatformSoftwareFedIfmMappingsParser(
    BaseParser[
        ShowPlatformSoftwareFedIfmMappingsResult,
        "ShowPlatformSoftwareFedIfmMappingsResultWithNulls",
    ]
):
    """Read FED IFM hardware mappings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedIfmMappingsResult:
        """Parse IFM hardware mappings."""
        header, rows = table(output, *_LAYOUTS)
        keys = _LAYOUTS[header]
        interfaces: dict[str, Mapping] = {}
        for line, values in rows:
            row = entry(Mapping, keys, values[1:], line)
            add(interfaces, interface_name(values[0]), row, line)
        return {"interfaces": interfaces}
