"""Parse IOS-XE show aaa fqdn all output."""

from ipaddress import ip_address
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_aaa_fqdn_all import ShowAaaFqdnAllResultWithNulls


FqdnName = Annotated[str, SchemaDoc("Fully qualified domain name.")]


class AaaFqdn(TypedDict):
    """Addresses and server groups for one AAA name."""

    protocol: NotRequired[str]
    ipv4_addresses: NotRequired[list[str]]
    ipv6_addresses: NotRequired[list[str]]
    groups: NotRequired[list[str]]


class ShowAaaFqdnAllResult(TypedDict):
    """AAA names and their resolved addresses."""

    fqdns: dict[FqdnName, AaaFqdn]


def _values(value: str) -> list[str]:
    if not has_value(value):
        return []
    return [item for item in value.split() if has_value(item)]


def _addresses(value: str, version: int, row: str) -> list[str]:
    addresses = _values(value)
    for address in addresses:
        try:
            family = ip_address(address).version
        except ValueError as exc:
            raise ValueError(f"Invalid AAA address: {row}") from exc
        if family != version:
            raise ValueError(f"Wrong address family: {row}")
    return addresses


@register(OS.CISCO_IOSXE, "show aaa fqdn all")
class ShowAaaFqdnAllParser(
    BaseParser[ShowAaaFqdnAllResult, "ShowAaaFqdnAllResultWithNulls"]
):
    """Parse show aaa fqdn all on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA})

    @classmethod
    def parse(cls, output: str) -> ShowAaaFqdnAllResult:
        """Read the CLI output."""
        lines = Lines(output, "show aaa fqdn all")
        result = ShowAaaFqdnAllResult(fqdns={})
        while lines.next_line:
            name = lines.expect(r"FQDN Name\s*:\s*(\S+)")
            entry = AaaFqdn()
            if protocol := lines.value(r"Protocol\s*:\s*(.+)"):
                entry["protocol"] = protocol
            if row := lines.take(r"IPv4s\s*:\s*(.*)"):
                entry["ipv4_addresses"] = _addresses(row[1], 4, row[0])
            if row := lines.take(r"IPv6s\s*:\s*(.*)"):
                entry["ipv6_addresses"] = _addresses(row[1], 6, row[0])
            if row := lines.take(r"Groups\s*:\s*(.*)"):
                entry["groups"] = _values(row[1])
            add(result["fqdns"], name[1], entry, name[0])
        return result
