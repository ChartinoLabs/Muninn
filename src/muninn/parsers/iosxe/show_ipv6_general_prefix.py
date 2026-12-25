"""Parse IOS-XE show ipv6 general-prefix output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._dhcp import IPV6, lifetime
from muninn.parsers.iosxe._fhs import present, report_lines
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, Prefix, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_general_prefix import (
        ShowIpv6GeneralPrefixResultWithNulls,
    )

PrefixName = Annotated[str, SchemaDoc("IPv6 general prefix name.")]


class PrefixInfo(TypedDict):
    """Prefix lifetimes and use by interface."""

    valid_lifetime: NotRequired[int | str]
    preferred_lifetime: NotRequired[int | str]
    interfaces: NotRequired[dict[InterfaceName, str]]


class GeneralPrefix(TypedDict):
    """Acquisition method and address prefixes."""

    acquired_via: str
    prefixes: dict[Prefix, PrefixInfo]


class ShowIpv6GeneralPrefixResult(TypedDict):
    """Named IPv6 general prefixes."""

    general_prefixes: dict[PrefixName, GeneralPrefix]


def _prefix(lines: Lines, row: re.Match[str]) -> PrefixInfo:
    entry = PrefixInfo()
    if present(row[2]):
        entry["valid_lifetime"] = lifetime(row[2])
    if present(row[3]):
        entry["preferred_lifetime"] = lifetime(row[3])
    while port := lines.take(rf"({INTERFACE_NAME}) \((.+)\)"):
        name = canonical_interface_name(port[1], os=OS.CISCO_IOSXE)
        add(entry.setdefault("interfaces", {}), name, port[2], port[0])
    return entry


@register(OS.CISCO_IOSXE, "show ipv6 general-prefix")
class ShowIpv6GeneralPrefixParser(
    BaseParser[ShowIpv6GeneralPrefixResult, "ShowIpv6GeneralPrefixResultWithNulls"]
):
    """Parse show ipv6 general-prefix."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6GeneralPrefixResult:
        """Read the CLI output."""
        lines = report_lines(output, cls.command)
        result = ShowIpv6GeneralPrefixResult(general_prefixes={})
        while lines.next_line:
            header = lines.expect(r"IPv6 Prefix (\S+), acquired via (.+)")
            group = GeneralPrefix(acquired_via=header[2], prefixes={})
            add(result["general_prefixes"], header[1], group, header[0])
            while row := lines.take(
                rf"({IPV6}/\d+) Valid lifetime (.+?), preferred lifetime (.+)"
            ):
                add(group["prefixes"], row[1], _prefix(lines, row), row[0])
            if not group["prefixes"]:
                raise ValueError(
                    f"Missing general prefix: {lines.next_line or header[0]}"
                )
        return result
