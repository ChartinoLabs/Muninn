"""Parse IOS-XE show ipv6 dhcp binding output."""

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
    from muninn.nulls.iosxe.show_ipv6_dhcp_binding import (
        ShowIpv6DhcpBindingResultWithNulls,
    )

ClientAddress = Annotated[str, SchemaDoc("Client IPv6 address.")]
Duid = Annotated[str, SchemaDoc("DHCPv6 client unique identifier.")]
IaType = Annotated[str, SchemaDoc("Identity association type, such as PD or NA.")]
IaId = Annotated[str, SchemaDoc("Identity association ID as printed.")]
Address = Annotated[str, SchemaDoc("Assigned IPv6 address.")]


class Lease(TypedDict, total=False):
    """Lifetimes and expiration of one address or delegated prefix."""

    preferred_lifetime: int | str
    valid_lifetime: int | str
    expires_at: str
    expires_in_seconds: int


class IdentityAssociation(TypedDict, total=False):
    """Timers and leases belonging to an IA."""

    t1: int | str
    t2: int | str
    prefixes: dict[Prefix, Lease]
    addresses: dict[Address, Lease]


class Binding(TypedDict):
    """Client details and identity associations by type and ID."""

    username: NotRequired[str]
    interface: NotRequired[str]
    identity_associations: NotRequired[dict[IaType, dict[IaId, IdentityAssociation]]]


class VrfBindings(TypedDict):
    """DHCPv6 bindings by client address and DUID."""

    clients: dict[ClientAddress, dict[Duid, Binding]]


class ShowIpv6DhcpBindingResult(TypedDict):
    """DHCPv6 client bindings within each VRF."""

    vrfs: dict[VrfName, VrfBindings]


_CLIENT = re.compile(rf"Client:\s+({IPV6})")
_LABELS = {
    "DUID": "duid",
    "Username": "username",
    "VRF": "vrf",
    "Interface": "interface",
}
_IA = re.compile(rf"IA (\S+):\s+IA ID (\S+),\s+T1 ({VALUE}),\s+T2 ({VALUE})")
_LEASE = re.compile(rf"(Prefix|Address):\s+({IPV6}(?:/\d+)?)")
# Infinite lifetimes have an extra comma after each value.
_LIFETIMES = re.compile(
    rf"preferred lifetime ({VALUE}),\s*,?\s*valid lifetime ({VALUE}),?"
)
_EXPIRY = re.compile(r"expires at (.+) \((.+) seconds\)")


def _lease(lines: list[str]) -> Lease:
    lease = Lease()
    for line in lines:
        if match := _LIFETIMES.fullmatch(line):
            check_new(lease, "preferred_lifetime", line)
            check_new(lease, "valid_lifetime", line)
            if not missing(match[1]):
                lease["preferred_lifetime"] = lifetime(match[1])
            if not missing(match[2]):
                lease["valid_lifetime"] = lifetime(match[2])
        elif match := _EXPIRY.fullmatch(line):
            check_new(lease, "expires_at", line)
            check_new(lease, "expires_in_seconds", line)
            if not missing(match[1]):
                lease["expires_at"] = match[1]
            if (remaining := count(match[2], line)) is not None:
                lease["expires_in_seconds"] = remaining
        else:
            raise ValueError(f"Invalid DHCPv6 lease row: {line}")
    return lease


def _association(header: re.Match[str], lines: list[str]) -> IdentityAssociation:
    entry = IdentityAssociation()
    if not missing(header[3]):
        entry["t1"] = lifetime(header[3])
    if not missing(header[4]):
        entry["t2"] = lifetime(header[4])
    for row, details in blocks(lines, _LEASE):
        if row[1] == "Prefix":
            leases = entry.setdefault("prefixes", {})
        else:
            leases = entry.setdefault("addresses", {})
        check_new(leases, row[2], row[0])
        leases[row[2]] = _lease(details)
    return entry


def _binding(info: dict[str, str], lines: list[str]) -> Binding:
    binding = Binding()
    if "username" in info and info["username"].casefold() != "unassigned":
        binding["username"] = info["username"]
    if "interface" in info:
        binding["interface"] = canonical_interface_name(
            info["interface"], os=OS.CISCO_IOSXE
        )
    for header, body in blocks(lines, _IA):
        associations = binding.setdefault("identity_associations", {}).setdefault(
            header[1], {}
        )
        check_new(associations, header[2], header[0])
        associations[header[2]] = _association(header, body)
    return binding


@register(OS.CISCO_IOSXE, "show ipv6 dhcp binding")
class ShowIpv6DhcpBindingParser(
    BaseParser[ShowIpv6DhcpBindingResult, "ShowIpv6DhcpBindingResultWithNulls"]
):
    """Parse show ipv6 dhcp binding."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.DHCP})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6DhcpBindingResult:
        """Separate client metadata from the IA records that follow it."""
        vrfs: dict[str, VrfBindings] = {}
        for client, lines in blocks(cli_lines(output, cls.command), _CLIENT):
            start = next(
                (i for i, line in enumerate(lines) if line.startswith("IA ")),
                len(lines),
            )
            info = fields(lines[:start], _LABELS)
            if "vrf" not in info or "duid" not in info:
                raise ValueError(f"Missing VRF or DUID: {client[0]}")
            vrf = vrfs.setdefault(info["vrf"], VrfBindings(clients={}))
            bindings = vrf["clients"].setdefault(client[1], {})
            check_new(bindings, info["duid"], client[0])
            bindings[info["duid"]] = _binding(info, lines[start:])
        if not vrfs:
            raise ValueError("Missing DHCPv6 clients")
        return ShowIpv6DhcpBindingResult(vrfs=vrfs)
