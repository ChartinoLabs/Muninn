"""Parse IOS-XE FED IPv4 and IPv6 source guard details."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fed_access import (
    HEX,
    AsicId,
    column_rows,
    fed_lines,
    heading,
    values,
)
from muninn.parsers.iosxe._fields import CELL, add
from muninn.patterns import IPV4_ADDRESS, MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_security_fed_ipsg_if_id_detail import (  # noqa: E501
        ShowPlatformSoftwareFedSecurityFedIpsgIfIdDetailResultWithNulls,
    )


IpAddress = Annotated[str, SchemaDoc("Source guard IP address.")]
CounterOid = Annotated[str, SchemaDoc("Counter object ID.")]


class Counter(TypedDict, total=False):
    """Hardware position and hit count."""

    position: int
    hit_counter: int


class Binding(TypedDict):
    """Source guard rule with decimal and hexadecimal handles."""

    prefix: NotRequired[int]
    ip_handle: NotRequired[str]
    ip_handle_hex: NotRequired[str]
    type: NotRequired[str]
    action: NotRequired[str]
    ec_state: NotRequired[str]
    mac: NotRequired[str]
    mac_handle: NotRequired[str]
    mac_handle_hex: NotRequired[str]
    counters: NotRequired[dict[AsicId, dict[CounterOid, Counter]]]


class ShowPlatformSoftwareFedSecurityFedIpsgIfIdDetailResult(TypedDict):
    """Source guard rules by VLAN and IP address."""

    vlans: dict[VlanId, dict[IpAddress, Binding]]


_IP_HANDLE = (
    rf"(?P<ip_handle>{NUMBER})"
    rf"(?:\s+\[(?P<ip_handle_hex>{HEX}|{PLACEHOLDER})\])?(?!\s+\[)"
)
_TAIL = (
    rf"\s+(?P<action>{CELL})\s+(?P<ec_state>{CELL})\s+(?P<_vlan>\d+)"
    rf"(?:\s+(?P<mac>{MAC_ADDRESS_COLON}|{PLACEHOLDER})(?:\s+(?P<mac_handle>{NUMBER})"
    rf"(?:\s+\[(?P<mac_handle_hex>{HEX}|{PLACEHOLDER})\])?)?)?"
)
_V4 = rf"({IPV4_ADDRESS})\s+{_IP_HANDLE}\s+(?P<type>\S+(?: \S+)*)(?=\s{{2,}})" + _TAIL
_V6 = rf"([\da-fA-F]*:[\da-fA-F:]+)\s+(?P<prefix>{NUMBER})\s+{_IP_HANDLE}" + _TAIL
_COUNTER = (
    rf"Counter OID \(({HEX})\s*\) on ASIC \((\d+)\s*\)"
    rf"\s+Position \((?P<position>{NUMBER})\s*\)"
    rf"\s+Hit-Counter \((?P<hit_counter>{NUMBER})\s*\)"
)


@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed (?P<mode>active|standby) "
        r"security-fed ipsg if-id (?P<if_id>[^\s|]+) detail"
    ),
    doc_template=(
        "show platform software fed <mode> security-fed ipsg if-id <if-id> detail"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"security-fed ipsg if-id (?P<if_id>[^\s|]+) detail"
    ),
    doc_template=(
        "show platform software fed switch <switch> "
        "security-fed ipsg if-id <if-id> detail"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed (?P<mode>active|standby) "
        r"security-fed ipv6sg if-id (?P<if_id>[^\s|]+)"
    ),
    doc_template=(
        "show platform software fed <mode> security-fed ipv6sg if-id <if-id>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"security-fed ipv6sg if-id (?P<if_id>[^\s|]+)"
    ),
    doc_template=(
        "show platform software fed switch <switch> security-fed ipv6sg if-id <if-id>"
    ),
)
class ShowPlatformSoftwareFedSecurityFedIpsgIfIdDetailParser(
    BaseParser[
        ShowPlatformSoftwareFedSecurityFedIpsgIfIdDetailResult,
        "ShowPlatformSoftwareFedSecurityFedIpsgIfIdDetailResultWithNulls",
    ]
):
    """Parse FED IPv4 and IPv6 source guard details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.MAC}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformSoftwareFedSecurityFedIpsgIfIdDetailResult:
        """Read IPv4 and IPv6 source guard details."""
        lines = fed_lines(output)
        if re.match(r"IP\s+Prefix\b", lines.next_line):
            starts = heading(
                lines, "IP Prefix Handle ACTION EC_STATE vlan Mac Handle", r"=+"
            )
            pattern = _V6
        else:
            starts = heading(
                lines, "IP Handle TYPE ACTION EC_STATE vlan Mac Handle", r"=+"
            )
            # Values in these three columns start up to two spaces before the label.
            starts[3:6] = [start - 2 for start in starts[3:6]]
            pattern = _V4
        result = ShowPlatformSoftwareFedSecurityFedIpsgIfIdDetailResult(vlans={})
        for row in column_rows(lines, pattern, starts):
            entry = cast(Binding, values(row, "prefix"))
            while counter := lines.take(_COUNTER):
                oids = entry.setdefault("counters", {}).setdefault(counter[2], {})
                fields = values(counter, "position", "hit_counter")
                add(oids, counter[1], cast(Counter, fields), counter[0])
            add(result["vlans"].setdefault(row["_vlan"], {}), row[1], entry, row[0])
        lines.finish()
        return result
