"""Parse IOS-XE NHRP cache entries."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._routing import VRF_ARGUMENT
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import InterfaceName, Prefix, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, cli_lines
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_nhrp import ShowIpNhrpResultWithNulls

NextHopAddress = Annotated[str, SchemaDoc("Next-hop IPv4 address.")]
MetadataType = Annotated[str, SchemaDoc("Metadata Exchange Framework type.")]


class Metadata(TypedDict):
    """MEF state and extension data."""

    state: NotRequired[str]
    ext_data: NotRequired[str]


class Mapping(TypedDict):
    """One next-hop mapping."""

    created: str
    expire: str
    type: str
    flags: NotRequired[list[str]]
    nbma_address: str
    preference: NotRequired[int]
    requester: NotRequired[str]
    request_id: NotRequired[int]
    no_socket: NotRequired[bool]
    metadata_exchange_framework: NotRequired[dict[MetadataType, Metadata]]


class ShowIpNhrpResult(TypedDict):
    """Mappings by interface, prefix and next hop."""

    interfaces: dict[InterfaceName, dict[Prefix, dict[NextHopAddress, Mapping]]]


_HEADER = re.compile(rf"({IPV4_PREFIX}) via ({IPV4_ADDRESS})")
_TIMING = re.compile(
    rf"({INTERFACE_NAME}) created (\S+), (?:expire (\S+)|(\S+) expire)"
)
_TYPE = re.compile(r"Type: ([^,]+), Flags:(?: (.+))?")
_NBMA = re.compile(rf"NBMA address: ({IPV4_ADDRESS})")
_REQUESTER = re.compile(rf"Requester: ({IPV4_ADDRESS}) Request ID: (\S+)")
_UNSET = {"-", "--", "n/a", "none", "not set", "unknown"}


def _number(value: str, line: str) -> int | None:
    if value.lower() in _UNSET:
        return None
    if not value.isdecimal():
        raise ValueError(f"Invalid NHRP value: {line}")
    return int(value)


def _mapping_details(entry: Mapping, lines: list[str]) -> None:
    for line in lines:
        if line.startswith("Preference:"):
            if "preference" in entry:
                raise ValueError(f"Duplicate NHRP preference: {line}")
            value = _number(line.removeprefix("Preference:").strip(), line)
            if value is not None:
                entry["preference"] = value
        elif line.startswith("Requester:"):
            match = _REQUESTER.fullmatch(line)
            if not match or "requester" in entry:
                raise ValueError(f"Invalid or duplicate NHRP requester: {line}")
            entry["requester"] = match[1]
            value = _number(match[2], line)
            if value is not None:
                entry["request_id"] = value


def _metadata(rows: list[str]) -> dict[str, Metadata]:
    lines = Lines("\n".join(rows))
    lines.expect(r"Type\s+State")
    entries: dict[str, Metadata] = {}
    while lines.rows:
        row = lines.expect(r"(\d+)\s+(.+)")
        entry = Metadata()
        if row[2].casefold() not in _UNSET:
            entry["state"] = row[2]
        if data := lines.value(r"MEF ext data:\s*(\S+)"):
            entry["ext_data"] = data
        add(entries, row[1], entry, row[0])
    if not entries:
        raise ValueError("Missing MEF entries")
    return entries


def _check_self_rows(lines: list[str]) -> None:
    """Validate the cache rows preceding the self report's MEF section."""
    rows = Lines("\n".join(lines))
    rows.expect(_TIMING.pattern)
    rows.expect(_TYPE.pattern)
    rows.expect(_NBMA.pattern)
    for line in rows.rows:
        if line != "(no-socket)" and not line.startswith(("Preference:", "Requester:")):
            raise ValueError(f"Unexpected NHRP self row: {line}")


def _mapping(lines: list[str]) -> tuple[str, Mapping]:
    marker = "Metadata Exchange Framework:"
    metadata = None
    if marker in lines:
        index = lines.index(marker)
        metadata = _metadata(lines[index + 1 :])
        lines = lines[:index]
        _check_self_rows(lines)
    interface, entry = _cache_entry(lines)
    if metadata:
        entry["metadata_exchange_framework"] = metadata
    return interface, entry


def _cache_entry(lines: list[str]) -> tuple[str, Mapping]:
    timing = kind = nbma = None
    for line in lines:
        if match := _TIMING.fullmatch(line):
            if timing:
                raise ValueError("Missing NHRP mapping header")
            timing = match
        elif line.startswith("Type:"):
            kind = _TYPE.fullmatch(line)
        elif line.startswith("NBMA address:"):
            nbma = _NBMA.fullmatch(line)
    if not (timing and kind and nbma):
        raise ValueError("Incomplete NHRP mapping")
    entry = Mapping(
        created=timing[2],
        expire=timing[3] or timing[4],
        type=kind[1],
        nbma_address=nbma[1],
    )
    if kind[2] and kind[2].lower() not in {"-", "none", "n/a"}:
        entry["flags"] = kind[2].split()
    if "(no-socket)" in lines:
        entry["no_socket"] = True
    _mapping_details(entry, lines)
    return canonical_interface_name(timing[1], os=OS.CISCO_IOSXE), entry


@register(
    OS.CISCO_IOSXE,
    rf"show ip nhrp vrf (?P<vrf>{VRF_ARGUMENT}) (?P<address>{IPV4_ADDRESS})",
    doc_template="show ip nhrp vrf <vrf> <address>",
)
@register(OS.CISCO_IOSXE, r"show ip nhrp vrf (?P<vrf>[^\s*]+)")
@register(OS.CISCO_IOSXE, "show ip nhrp self")
@register(OS.CISCO_IOSXE, "show ip nhrp detail")
@register(OS.CISCO_IOSXE, "show ip nhrp")
class ShowIpNhrpParser(BaseParser[ShowIpNhrpResult, "ShowIpNhrpResultWithNulls"]):
    """Parse the NHRP cache."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpNhrpResult:
        """Collect static and dynamic mappings."""
        result = ShowIpNhrpResult(interfaces={})
        lines = cli_lines(output)
        starts = [
            i
            for i, line in enumerate(lines)
            if re.match(rf"{IPV4_ADDRESS}(?:/| via )", line)
        ]
        if starts and starts[0] and "Metadata Exchange Framework:" in lines:
            raise ValueError(f"Unexpected NHRP self row: {lines[0]}")
        for start, end in zip(starts, [*starts[1:], len(lines)], strict=False):
            header = _HEADER.fullmatch(lines[start])
            if not header:
                raise ValueError("Malformed NHRP prefix or next hop")
            interface, entry = _mapping(lines[start + 1 : end])
            hops = (
                result["interfaces"].setdefault(interface, {}).setdefault(header[1], {})
            )
            if header[2] in hops:
                raise ValueError("Duplicate NHRP next hop")
            hops[header[2]] = entry
        if not starts:
            raise ValueError("No NHRP mappings found")
        return result
