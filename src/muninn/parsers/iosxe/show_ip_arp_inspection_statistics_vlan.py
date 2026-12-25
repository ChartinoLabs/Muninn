"""Parse IOS-XE show ip arp inspection statistics vlan output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import NUMBER, report_lines
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_arp_inspection_statistics_vlan import (
        ShowIpArpInspectionStatisticsVlanResultWithNulls,
    )


class Statistics(TypedDict, total=False):
    """Forwarding, filtering, and validation counts."""

    forwarded: int
    dropped: int
    dhcp_drops: int
    acl_drops: int
    dhcp_permits: int
    acl_permits: int
    probe_permits: int
    source_mac_failures: int
    dest_mac_failures: int
    ip_validation_failures: int
    invalid_protocol_data: int


class ShowIpArpInspectionStatisticsVlanResult(TypedDict):
    """Inspection statistics by VLAN."""

    vlans: dict[VlanId, Statistics]


_TABLES = (
    (
        r"Vlan\s+Forwarded\s+Dropped\s+DHCP Drops\s+ACL Drops",
        ("forwarded", "dropped", "dhcp_drops", "acl_drops"),
    ),
    (
        r"Vlan\s+DHCP Permits\s+ACL Permits\s+Probe Permits\s+Source MAC Failures",
        ("dhcp_permits", "acl_permits", "probe_permits", "source_mac_failures"),
    ),
    (
        r"Vlan\s+Dest MAC Failures\s+IP Validation Failures\s+Invalid Protocol Data",
        ("dest_mac_failures", "ip_validation_failures", "invalid_protocol_data"),
    ),
)


def _values(line: str, ends: list[int]) -> tuple[str, list[str]]:
    row = re.fullmatch(rf"(\d+)((?:\s+{NUMBER})+)", line)
    if not row:
        raise ValueError(f"Invalid statistics: {line}")
    vlan = row[1]
    counts = list(re.finditer(NUMBER, row[2]))
    if len(counts) == len(ends):
        return vlan, [count[0] for count in counts]
    # Counts are right-aligned. Measure from the end of the VLAN column
    # because Lines strips leading whitespace.
    aligned = {count.end(): count[0] for count in counts}
    if not aligned.keys() <= set(ends):
        raise ValueError(f"Misaligned statistics: {line}")
    return vlan, [aligned.get(end, "") for end in ends]


def _read_table(
    lines: Lines, fields: tuple[str, ...], vlans: dict[str, Statistics]
) -> None:
    rule = lines.expect(r"-+" + r"(?:\s+-+)" * len(fields))
    first, *columns = re.finditer(r"-+", rule[0])
    ends = [column.end() - first.end() for column in columns]
    seen: set[str] = set()
    while lines.next_line and not lines.next_line.startswith("Vlan "):
        row = lines.rows.popleft()
        vlan, values = _values(row, ends)
        if vlan in seen:
            raise ValueError(f"Duplicate statistics: {row}")
        seen.add(vlan)
        entry = vlans.setdefault(vlan, {})
        for key, value in zip(fields, values, strict=True):
            if value.isdecimal():
                cast(dict[str, int], entry)[key] = int(value)


_COMMAND = r"show ip arp inspection statistics vlan (?P<vlan>\d+)"


@register(
    OS.CISCO_IOSXE,
    _COMMAND,
    doc_template="show ip arp inspection statistics vlan <vlan>",
)
class ShowIpArpInspectionStatisticsVlanParser(
    BaseParser[
        ShowIpArpInspectionStatisticsVlanResult,
        "ShowIpArpInspectionStatisticsVlanResultWithNulls",
    ]
):
    """Parse show ip arp inspection statistics vlan."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> ShowIpArpInspectionStatisticsVlanResult:
        """Read the CLI output."""
        lines = report_lines(output, _COMMAND)
        vlans: dict[str, Statistics] = {}
        for header, fields in _TABLES:
            if lines.take(header):
                _read_table(lines, fields, vlans)
        lines.finish()
        if not vlans:
            raise ValueError("No ARP inspection statistics")
        return ShowIpArpInspectionStatisticsVlanResult(vlans=vlans)
