"""Parse show sd-routing control local-properties wan on IOS-XE."""

from collections import deque
from ipaddress import IPv4Address, IPv6Address
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, blocks, cli_lines
from ._sdwan import read_row
from ._sdwan_tables import missing
from ._security import table_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sd_routing_control_local_properties_wan import (
        ShowSdRoutingControlLocalPropertiesWanResultWithNulls,
    )


class WanInterface(TypedDict):
    """Addresses and transport status on one WAN interface."""

    public_ipv4: NotRequired[str]
    public_port: NotRequired[int]
    private_ipv4: NotRequired[str]
    private_ipv6: NotRequired[str]
    private_port: NotRequired[int]
    state: NotRequired[str]
    number_of_vmanages: NotRequired[int]
    control: NotRequired[str]
    stun: NotRequired[str]
    low_bandwidth_link: NotRequired[str]
    last_connection: NotRequired[str]
    spi_remaining_time: NotRequired[str]
    nat_type: NotRequired[str]
    vmanage_connection: NotRequired[int]
    region_ids: NotRequired[str]


class ShowSdRoutingControlLocalPropertiesWanResult(TypedDict):
    """WAN interface properties by interface name."""

    wan_interfaces: dict[InterfaceName, WanInterface]


def _interface(fields: dict[str, str], line: str) -> WanInterface:
    values: dict[str, str | int] = {}
    for key, value in fields.items():
        if missing(value):
            continue
        try:
            if key.endswith("_ipv4"):
                IPv4Address(value)
            elif key.endswith("_ipv6"):
                IPv6Address(value)
            if WanInterface.__annotations__[key] == NotRequired[int]:
                values[key] = int(value)
            else:
                values[key] = value
        except ValueError as exc:
            raise ValueError(f"Invalid WAN property: {line}") from exc
    return cast(WanInterface, values)


def _details(lines: list[str]) -> dict[str, WanInterface]:
    interfaces: dict[str, WanInterface] = {}
    for header, body in blocks(lines, rf"Interface\s+({INTERFACE_NAME})"):
        fields: dict[str, str] = {}
        for line in body:
            label, sep, value = line.partition(":")
            key = "_".join(label.lower().split())
            if not sep or not value.strip() or key not in WanInterface.__annotations__:
                raise ValueError(f"Unexpected WAN property: {line}")
            add(fields, key, value.strip(), line)
        name = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
        add(
            interfaces,
            name,
            _interface(fields, header[0] + " " + " ".join(body)),
            header[0],
        )
    return interfaces


@register(OS.CISCO_IOSXE, "show sd-routing control local-properties wan detail")
@register(OS.CISCO_IOSXE, "show sd-routing control local-properties wan ipv4")
@register(OS.CISCO_IOSXE, "show sd-routing control local-properties wan ipv6")
class ShowSdRoutingControlLocalPropertiesWanParser(
    BaseParser[
        ShowSdRoutingControlLocalPropertiesWanResult,
        "ShowSdRoutingControlLocalPropertiesWanResultWithNulls",
    ]
):
    """Parse show sd-routing control local-properties wan output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SDWAN, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSdRoutingControlLocalPropertiesWanResult:
        """Read the CLI records and reject unexpected rows."""
        rows = deque(cli_lines(output, aligned=True))
        if rows and rows[0].strip().startswith("NAT Type:"):
            read_row(rows, r"\s*NAT Type: E -- indicates .+")
            read_row(rows, r"\s*A -- indicates .+")
            read_row(rows, r"\s*N -- indicates .+")
            read_row(
                rows, r"\s*Note: Requires minimum two vbonds to learn the NAT type"
            )
        if rows and rows[0].startswith("Interface "):
            return ShowSdRoutingControlLocalPropertiesWanResult(
                wan_interfaces=_details([line.strip() for line in rows])
            )
        read_row(rows, r"\s*PUBLIC\s+(?:PUBLIC\s+)?PRIVATE\s+PRIVATE")
        header = read_row(
            rows, r"INTERFACE\s+(?:IPv4\s+PORT\s+IPv4|PORT\s+IPv6)\s+PORT\s+STATE"
        )
        read_row(rows, r"-{3,}")
        if not rows:
            raise ValueError("Missing WAN interfaces")
        keys = ["public_port", "private_ipv6", "private_port", "state"]
        if "IPv4" in header[0]:
            keys = [
                "public_ipv4",
                "public_port",
                "private_ipv4",
                "private_port",
                "state",
            ]
        interfaces: dict[str, WanInterface] = {}
        while rows:
            line = rows.popleft()
            if INTERFACE_NAME_RE.fullmatch(line) and rows and rows[0].startswith(" "):
                line += " " + rows.popleft().lstrip()
            interface, *fields = table_fields(line, header[0])
            if not INTERFACE_NAME_RE.fullmatch(interface) or not any(fields):
                raise ValueError(f"Unexpected WAN row: {line}")
            name = canonical_interface_name(interface, os=OS.CISCO_IOSXE)
            add(
                interfaces,
                name,
                _interface(dict(zip(keys, fields, strict=True)), line),
                line,
            )
        return ShowSdRoutingControlLocalPropertiesWanResult(wan_interfaces=interfaces)
