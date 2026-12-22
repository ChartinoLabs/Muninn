"""Parse IOS-XR 'show evpn evi inclusive-multicast'."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, TypeVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_evpn_evi_inclusive_multicast import (
        ShowEvpnEviInclusiveMulticastResultWithNulls,
    )

Evi = Annotated[str, SchemaDoc("EVPN instance number.")]
EthernetTag = Annotated[str, SchemaDoc("Ethernet tag.")]
OriginatingIp = Annotated[str, SchemaDoc("Originating IP address.")]


class Origin(TypedDict):
    """Inclusive multicast origin."""

    encapsulation: NotRequired[str]


Origins = dict[Evi, dict[EthernetTag, dict[OriginatingIp, Origin]]]

T = TypeVar("T", bound=Origin)


def add_origin(rows: dict[str, dict[str, dict[str, T]]], line: str, entry: T) -> None:
    """Index an origin by VPN, Ethernet tag and originating IP."""
    vpn, kind, tag, ip = line.split()
    if not tag.isdigit():
        raise ValueError(line)
    if kind.lower() not in {"n/a", "-", "none"}:
        entry["encapsulation"] = kind
    origins = rows.setdefault(vpn, {}).setdefault(tag, {})
    if ip in origins:
        raise ValueError(f"Repeated origin: {line}")
    origins[ip] = entry


@register(OS.CISCO_IOSXR, r"show evpn evi vpn-id (?P<vpn_id>\d+) inclusive-multicast")
@register(OS.CISCO_IOSXR, "show evpn evi inclusive-multicast")
class ShowEvpnEviInclusiveMulticastParser(
    BaseParser[Origins, "ShowEvpnEviInclusiveMulticastResultWithNulls"]
):
    """Parse evpn evi inclusive-multicast output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> Origins:
        """Extract evpn evi inclusive-multicast data."""
        rows: Origins = {}
        for raw in output.splitlines():
            line = raw.strip()
            if re.match(r"^\d+\s", line):
                add_origin(rows, line, Origin())
        if not rows and "Originating IP" not in output:
            raise ValueError("Missing multicast table")
        return rows
