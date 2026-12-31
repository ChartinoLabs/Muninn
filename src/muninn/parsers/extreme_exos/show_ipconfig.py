"""Parse Extreme EXOS 'show ipconfig' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated, unwrap_names
from muninn.parsers.extreme_exos._exos_fields import (
    fields,
    heading,
    insert,
    lines,
    number,
    port,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.extreme_exos.show_ipconfig import ShowIpconfigResultWithNulls


class Irdp(TypedDict, total=False):
    """Router discovery parameters."""

    advertisement_address: str
    maximum_interval: int
    minimum_interval: int
    lifetime: int
    preference: int


class Interface(TypedDict):
    """Interface address, flags, and secondary address count."""

    ip_address: NotRequired[str]
    flags: str
    nsia: NotRequired[Annotated[int, SchemaDoc("Number of secondary IP addresses.")]]


class ShowIpconfigResult(TypedDict):
    """IP configuration and interface status."""

    use_redirects: NotRequired[str]
    ip_option_lsrr: NotRequired[str]
    ip_option_ssrr: NotRequired[str]
    ip_option_rr: NotRequired[str]
    ip_option_ts: NotRequired[str]
    ip_option_ra: NotRequired[str]
    route_sharing: NotRequired[str]
    route_compression: NotRequired[str]
    originated_packets: NotRequired[str]
    max_shared_gateways_current: NotRequired[int]
    max_shared_gateways_configured: NotRequired[int]
    route_sharing_hash: NotRequired[str]
    irdp: NotRequired[Irdp]
    interfaces: dict[InterfaceName, Interface]


_SETTINGS = {
    "Use Redirects": "use_redirects",
    "IpOption LSRR": "ip_option_lsrr",
    "IpOption SSRR": "ip_option_ssrr",
    "IpOption RR": "ip_option_rr",
    "IpOption TS": "ip_option_ts",
    "IpOption RA": "ip_option_ra",
    "Route Sharing": "route_sharing",
    "Route Compression": "route_compression",
    "Originated Packets": "originated_packets",
    "Route Sharing Hash": "route_sharing_hash",
}
_INTERFACE = re.compile(
    rf"(\S+)\s+(?:(?:({IPV4_ADDRESS})\s*/(\d+)|((?i:-+|N/A|none|unknown)))\s+)?(\S+)(?:\s+(\S+))?"
)


def _interface(row: str) -> tuple[str, Interface]:
    match = _INTERFACE.fullmatch(row)
    if not match or (not match[2] and not match[4] and match.start(5) < 33):
        raise ValueError(f"Invalid IP interface: {row}")
    entry = Interface(flags=match[5])
    if match[2]:
        entry["ip_address"] = f"{match[2]}/{match[3]}"
    if populated(match[6]):
        entry["nsia"] = number(match[6], row)
    return match[1], entry


def _irdp(rows: list[str]) -> Irdp:
    result: dict[str, int | str] = {}
    for row in rows:
        for cell in re.split(r"\s{2,}(?=[A-Za-z]+(?: [A-Za-z]+)?:)", row):
            label, sep, value = cell.partition(":")
            key = label.lower().replace(" ", "_")
            if not sep or key not in Irdp.__annotations__:
                raise ValueError(f"Invalid IRDP setting: {row}")
            value = value.strip()
            if not populated(value):
                continue
            if key == "advertisement_address" and re.fullmatch(IPV4_ADDRESS, value):
                insert(result, key, value, row)
            elif key != "advertisement_address" and re.fullmatch(r"-?\d+", value):
                insert(result, key, int(value), row)
            else:
                raise ValueError(f"Invalid IRDP value: {row}")
    return cast(Irdp, result)


def _settings(rows: list[str]) -> dict[str, object]:
    result: dict[str, object] = {}
    if "IRDP:" in rows:
        index = rows.index("IRDP:")
        if irdp := _irdp(rows[index + 1 :]):
            result["irdp"] = irdp
        rows = rows[:index]
    for row in rows:
        label, sep, value = row.partition(":")
        label, value = label.strip(), value.strip()
        if label == "Max Shared Gateways" and (
            match := re.fullmatch(r"Current:\s+(\S+)\s+Configured:\s+(\S+)", value)
        ):
            gateways = {
                "max_shared_gateways_current": match[1],
                "max_shared_gateways_configured": match[2],
            }
            for key, count in fields(row, gateways, numbers=tuple(gateways)).items():
                insert(result, key, count, row)
        elif sep and label in _SETTINGS:
            if populated(value):
                insert(result, _SETTINGS[label], value, row)
        else:
            raise ValueError(f"Invalid IP setting: {row}")
    return result


@register(OS.EXTREME_EXOS, "show ipconfig")
class ShowIpconfigParser(BaseParser[ShowIpconfigResult, "ShowIpconfigResultWithNulls"]):
    """Parse 'show ipconfig'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpconfigResult:
        """Parse the output of 'show ipconfig'."""
        rows = lines(output)
        index = next(
            (i for i, row in enumerate(rows) if row.lstrip().startswith("Interface ")),
            len(rows),
        )
        if index == len(rows):
            raise ValueError(f"Missing interface heading: {rows}")
        data = heading(rows[index:], "Interface IP Address Flags nSIA")
        result = cast(
            ShowIpconfigResult, _settings([row.strip() for row in rows[:index]])
        )
        interfaces: dict[str, Interface] = {}
        legend = False
        for row in unwrap_names(data):
            legend = legend or row.startswith("Flags:")
            if legend and re.match(r"(?:Flags: )?\(\w+\s*\) ", row.strip()):
                continue
            name, entry = _interface(row.strip())
            insert(interfaces, port(name), entry, row)
        if not interfaces:
            raise ValueError("Missing IP interfaces")
        result["interfaces"] = interfaces
        return result
