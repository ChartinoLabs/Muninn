"""Parse IOS-XE show ipv6 dhcp relay binding output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._dhcp import (
    IPV6,
    VALUE,
    blocks,
    check_new,
    cli_lines,
    count,
    fields,
    lifetime,
    missing,
)
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_dhcp_relay_binding import (
        ShowIpv6DhcpRelayBindingResultWithNulls,
    )

Counter = Annotated[
    str, SchemaDoc("Relay binding summary label in lowercase with underscores.")
]


class RelayBinding(TypedDict):
    """Relay interface, identity association, and lease details."""

    interface: NotRequired[str]
    duid: NotRequired[str]
    iaid: NotRequired[str]
    lifetime: NotRequired[int | str]
    expiration: NotRequired[str]


class VrfBindings(TypedDict):
    """Relay bindings for one VRF."""

    prefixes: dict[Prefix, RelayBinding]


class ShowIpv6DhcpRelayBindingResult(TypedDict):
    """Relay bindings by VRF and the printed summary."""

    vrfs: dict[VrfName, VrfBindings]
    summary: NotRequired[dict[Counter, int]]


_SECTION = re.compile(r"Relay Bindings associated with (\S+) vrf:|Summary:")
_PREFIX = re.compile(rf"Prefix:\s+({IPV6}/\d+)(?:\s+\(({VALUE})?\))?")
_LABELS = {
    "DUID": "duid",
    "IAID": "iaid",
    "lifetime": "lifetime",
    "expiration": "expiration",
}


def _binding(interface: str, lines: list[str]) -> RelayBinding:
    values = fields(lines, _LABELS)
    entry = RelayBinding()
    if not missing(interface):
        entry["interface"] = canonical_interface_name(interface, os=OS.CISCO_IOSXE)
    if "duid" in values:
        entry["duid"] = values["duid"]
    if "iaid" in values:
        entry["iaid"] = values["iaid"]
    if "lifetime" in values:
        entry["lifetime"] = lifetime(values["lifetime"])
    if "expiration" in values:
        entry["expiration"] = values["expiration"]
    return entry


def _summary(lines: list[str]) -> dict[str, int]:
    summary: dict[str, int] = {}
    for line in lines:
        match = re.fullmatch(r"Total number of ([^=]+?)\s*=\s*(.*)", line)
        if not match:
            raise ValueError(f"Invalid relay binding summary: {line}")
        name = "_".join(match[1].lower().split())
        check_new(summary, name, line)
        if (number := count(match[2], line)) is not None:
            summary[name] = number
    return summary


@register(OS.CISCO_IOSXE, "show ipv6 dhcp relay binding")
class ShowIpv6DhcpRelayBindingParser(
    BaseParser[
        ShowIpv6DhcpRelayBindingResult, "ShowIpv6DhcpRelayBindingResultWithNulls"
    ]
):
    """Parse show ipv6 dhcp relay binding."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.DHCP})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6DhcpRelayBindingResult:
        """Collect per-VRF delegated prefixes and the relay summary."""
        result = ShowIpv6DhcpRelayBindingResult(vrfs={})
        for section, lines in blocks(cli_lines(output, cls.command), _SECTION):
            if section[0] == "Summary:":
                check_new(result, "summary", section[0])
                result["summary"] = _summary(lines)
                continue
            vrf = result["vrfs"].setdefault(section[1], VrfBindings(prefixes={}))
            for row, body in blocks(lines, _PREFIX):
                check_new(vrf["prefixes"], row[1], row[0])
                vrf["prefixes"][row[1]] = _binding(row[2] or "", body)
        if not any(vrf["prefixes"] for vrf in result["vrfs"].values()):
            raise ValueError("Missing DHCPv6 relay bindings")
        return result
