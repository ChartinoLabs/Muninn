"""Parse IOS-XE 'show umbrella config' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import CELL, add, read_fields
from ._security import IP_ADDRESS, NUMBER, PLACEHOLDER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_umbrella_config import (
        ShowUmbrellaConfigResultWithNulls,
    )


Direction = Annotated[str, SchemaDoc("Umbrella configuration direction, in or out.")]


class Interface(TypedDict, total=False):
    """Umbrella settings for one interface."""

    mode: str
    dca: str
    tag: str
    device_id: str


class Vrf(TypedDict):
    """Interfaces in one Umbrella VRF."""

    vrf_id: NotRequired[str]
    interfaces: dict[InterfaceName, Interface]


class InterfaceConfig(TypedDict):
    """Reported interface count and VRFs for a direction."""

    number_of_interfaces: NotRequired[int]
    vrfs: dict[VrfName, Vrf]


class ShowUmbrellaConfigResult(TypedDict):
    """Umbrella service, resolver order, and interface configuration."""

    token: NotRequired[str]
    api_key: NotRequired[str]
    organization_id: NotRequired[str]
    local_domain_regex_parameter_map_name: NotRequired[str]
    dnscrypt: NotRequired[str]
    public_key: NotRequired[str]
    udp_timeout_seconds: NotRequired[int]
    resolver_addresses: NotRequired[list[str]]
    interface_config: NotRequired[dict[Direction, InterfaceConfig]]
    configured_parameter_maps: NotRequired[list[str]]


_SETTINGS = {
    "Token": "token",  # nosec B105
    "API-KEY": "api_key",
    "OrganizationID": "organization_id",
    "Local Domain Regex parameter-map name": "local_domain_regex_parameter_map_name",
    "DNSCrypt": "dnscrypt",
    "Public-key": "public_key",
    "UDP Timeout": "udp_timeout_seconds",
}


def _numbered(lines: Lines, pattern: str = CELL) -> list[str]:
    values: list[str] = []
    while row := lines.take(rf"\d+\.\s+({pattern})"):
        if has_value(row[1]):
            values.append(row[1])
    return values


def _interfaces(lines: Lines, count: str | None) -> InterfaceConfig:
    vrfs: dict[str, Vrf] = {}
    while row := lines.take(r"\d+\.\s+(\S+)"):
        name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
        settings = []
        while field := lines.take(r"(?:Mode|DCA|Tag|Device-id)\s*:.*"):
            settings.append(field[0])
        entry = read_fields(
            settings,
            {"Mode": "mode", "DCA": "dca", "Tag": "tag", "Device-id": "device_id"},
            set(),
            strict=True,
        )
        vrf = lines.expect(rf"VRF\s*:\s*(.+?)\s*\(Id:\s*{NUMBER}\)")
        group = vrfs.setdefault(vrf[1], Vrf(interfaces={}))
        if vrf[2]:
            if group.get("vrf_id", vrf[2]) != vrf[2]:
                raise ValueError(f"Conflicting VRF ID: {vrf[0]}")
            group["vrf_id"] = vrf[2]
        add(group["interfaces"], name, cast(Interface, entry), row[0])
    if count and int(count) and not vrfs:
        raise ValueError(f"Missing Umbrella interfaces before: {lines.next_line}")
    result = InterfaceConfig(vrfs=vrfs)
    if count:
        result["number_of_interfaces"] = int(count)
    return result


@register(OS.CISCO_IOSXE, "show umbrella config")
class ShowUmbrellaConfigParser(
    BaseParser[ShowUmbrellaConfigResult, "ShowUmbrellaConfigResultWithNulls"]
):
    """Parser for 'show umbrella config' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowUmbrellaConfigResult:
        """Keep both reported directions even when they contain no interfaces."""
        lines = Lines(output, "show umbrella config")
        lines.expect("Umbrella Configuration")
        lines.expect("=+")
        settings = []
        while lines.rows and lines.next_line.partition(":")[0].rstrip() in _SETTINGS:
            settings.append(lines.rows.popleft())
        fields = read_fields(
            settings,
            _SETTINGS,
            {"udp_timeout_seconds"},
            strict=True,
            units={"udp_timeout_seconds": "seconds"},
        )
        result = cast(ShowUmbrellaConfigResult, fields)
        if lines.take("Resolver address:"):
            result["resolver_addresses"] = _numbered(
                lines, rf"{IP_ADDRESS}|{PLACEHOLDER}"
            )
        if lines.take("Umbrella Interface Config:"):
            directions: dict[str, InterfaceConfig] = {}
            while row := lines.take(
                rf'Number of interfaces with "umbrella (\S+)" config:\s*{NUMBER}'
            ):
                add(directions, row[1], _interfaces(lines, row[2]), row[0])
            result["interface_config"] = directions
        if lines.take("Configured Umbrella Parameter-maps:"):
            result["configured_parameter_maps"] = _numbered(lines)
        lines.finish()
        if not result:
            raise ValueError("Missing Umbrella configuration")
        return result
