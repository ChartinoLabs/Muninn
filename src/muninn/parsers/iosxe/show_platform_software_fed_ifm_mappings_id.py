"""Parse IOS-XE FED IFM identifier lookups."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_unset
from muninn.parsers.iosxe._fed_ifm import entry, interface_name, table
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_ifm_mappings_id import (
        ShowPlatformSoftwareFedIfmMappingsIdResultWithNulls,
    )

MappingId = Annotated[str, SchemaDoc("Identifier in the first mapping column.")]


class Interface(TypedDict, total=False):
    """Interface ID and the type column, when printed."""

    if_id: str
    type: str
    if_type: str


class ShowPlatformSoftwareFedIfmMappingsIdResult(TypedDict, total=False):
    """Mappings by printed identifier and interface, including shared GIDs."""

    gids: dict[MappingId, dict[InterfaceName, Interface]]
    gpns: dict[MappingId, dict[InterfaceName, Interface]]
    l3if_le: dict[MappingId, dict[InterfaceName, Interface]]
    port_le: dict[MappingId, dict[InterfaceName, Interface]]
    channels: dict[MappingId, dict[InterfaceName, Interface]]


_LAYOUTS = {
    "GID Interface IF_ID Type": ("gids", "if_id type"),
    "GPN Interface IF_ID IF_TYPE": ("gpns", "if_id if_type"),
    "L3IF_LE Interface IF_ID Type": ("l3if_le", "if_id type"),
    "Port_LE Interface IF_ID Type": ("port_le", "if_id type"),
    "Chan Interface IF_ID": ("channels", "if_id"),
}


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ifm mappings gid "
    r"(?P<gid_num>[^\s|]+)",
    doc_template=(
        "show platform software fed switch <switch> ifm mappings gid <gid-num>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ifm mappings "
    r"(?P<ifm_type>(?!(?:etherchannel|lpn|gpn|port-le|l3if-le)\b)[^\s|]+)",
    doc_template="show platform software fed switch <switch> ifm mappings <ifm-type>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ifm mappings gpn",
    doc_template="show platform software fed switch <switch> ifm mappings gpn",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ifm mappings gpn",
    doc_template="show platform software fed <mode> ifm mappings gpn",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ifm mappings l3if-le",
    doc_template="show platform software fed switch <switch> ifm mappings l3if-le",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ifm mappings l3if-le",
    doc_template="show platform software fed <mode> ifm mappings l3if-le",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ifm mappings port-le",
    doc_template="show platform software fed switch <switch> ifm mappings port-le",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ifm mappings port-le",
    doc_template="show platform software fed <mode> ifm mappings port-le",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ifm mappings etherchannel",
    doc_template=(
        "show platform software fed switch <switch> ifm mappings etherchannel"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ifm mappings etherchannel",
    doc_template="show platform software fed <mode> ifm mappings etherchannel",
)
class ShowPlatformSoftwareFedIfmMappingsIdParser(
    BaseParser[
        ShowPlatformSoftwareFedIfmMappingsIdResult,
        "ShowPlatformSoftwareFedIfmMappingsIdResultWithNulls",
    ]
):
    """Read FED IFM identifier lookups."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedIfmMappingsIdResult:
        """Parse IFM identifier lookups."""
        header, rows = table(output, *_LAYOUTS)
        section, keys = _LAYOUTS[header]
        mappings: dict[str, dict[str, Interface]] = {}
        for line, values in rows:
            identifier, name = values[:2]
            if is_unset(name) or not re.fullmatch(r"0x[\da-fA-F]+|\d+", identifier):
                raise ValueError(f"Invalid IFM mapping: {line}")
            row = entry(Interface, keys, values[2:], line)
            add(mappings.setdefault(identifier, {}), interface_name(name), row, line)
        return {section: mappings}
