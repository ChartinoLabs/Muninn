"""Parse IOS-XE 'show l2vpn evpn mac summary' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import DomainId, add, cells, lines, present
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import Evi, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_mac_summary import (
        EvpnAddressSummaryWithNulls,
    )


class AddressCounts(TypedDict):
    """Counts in the selected MAC or IP columns."""

    remote: NotRequired[int]
    local: NotRequired[int]
    duplicate: NotRequired[int]


class DomainCounts(AddressCounts):
    """Address counts and Ethernet tag for a VLAN or bridge domain."""

    ether_tag: NotRequired[int]


class InstanceCounts(TypedDict):
    """Counts within one EVPN instance."""

    vlans: NotRequired[dict[VlanId, DomainCounts]]
    bridge_domains: NotRequired[dict[DomainId, DomainCounts]]


class EvpnAddressSummary(TypedDict):
    """Per-instance counts and the optional printed total."""

    evis: dict[Evi, InstanceCounts]
    total: NotRequired[AddressCounts]


def _columns(header: str, kind: str) -> tuple[str, list[str]]:
    match = re.fullmatch(r"EVI\s+(VLAN|BD)\s+Ether Tag\s+(.+)", header)
    if not match:
        raise ValueError(f"Invalid EVPN summary header: {header}")
    names = {"Remote": "remote", "Local": "local", "Dup": "duplicate"}
    tokens = match[2].split()
    if len(tokens) % 2:
        raise ValueError(f"Incomplete EVPN summary header: {header}")
    columns: list[str] = []
    for name, unit in zip(tokens[::2], tokens[1::2], strict=True):
        if unit != kind or name not in names or names[name] in columns:
            raise ValueError(f"Invalid EVPN summary column: {header}")
        columns.append(names[name])
    return match[1], columns


def _counts(columns: list[str], values: list[str], line: str) -> dict[str, int]:
    try:
        return {
            key: int(value)
            for key, value in zip(columns, values, strict=True)
            if present(value)
        }
    except ValueError as exc:
        raise ValueError(f"Invalid EVPN count: {line}") from exc


def parse_summary(output: str, kind: str) -> EvpnAddressSummary:
    """Read all columns selected by the MAC or IP summary header."""
    rows = lines(output, aligned=True)
    header = next(rows, "")
    domain, columns = _columns(header.strip(), kind)
    starts = [
        m.start()
        for m in re.finditer(r"\b(?:EVI|VLAN|BD|Ether|Remote|Local|Dup)\b", header)
    ]
    result = EvpnAddressSummary(evis={})
    for line in rows:
        if "---" in line and SEPARATOR_DASH_SPACE_RE.fullmatch(line):
            continue
        values = line.split()
        if len(values) != len(starts):
            values = cells(line, starts)
        if "total" in result:
            raise ValueError(f"Unexpected row after EVPN total: {line}")
        if values[0] == "Total":
            if values[1] or values[2]:
                raise ValueError(f"Invalid EVPN total: {line}")
            result["total"] = cast(AddressCounts, _counts(columns, values[3:], line))
            continue
        if not all(v.isdecimal() for v in values[:2]):
            raise ValueError(f"Invalid EVPN summary row: {line}")
        instance = result["evis"].setdefault(values[0], {})
        if domain == "VLAN":
            domains = instance.setdefault("vlans", {})
        else:
            domains = instance.setdefault("bridge_domains", {})
        counts = _counts(["ether_tag", *columns], values[2:], line)
        add(domains, values[1], cast(DomainCounts, counts), line)
    if not result["evis"]:
        raise ValueError("No EVPN summary rows")
    return result


@register(
    OS.CISCO_IOSXE,
    r"show l2vpn evpn mac bridge-domain (?P<bridge_domain>\d+) "
    r"(?P<mac_type>local|remote|duplicate) summary",
    doc_template="show l2vpn evpn mac bridge-domain <bridge-domain> <mac-type> summary",
)
@register(
    OS.CISCO_IOSXE,
    r"show l2vpn evpn mac bridge-domain (?P<bridge_domain>\d+) summary",
    doc_template="show l2vpn evpn mac bridge-domain <bridge-domain> summary",
)
@register(
    OS.CISCO_IOSXE,
    r"show l2vpn evpn mac (?P<mac_type>local|remote|duplicate) summary",
    doc_template="show l2vpn evpn mac <mac-type> summary",
)
@register(OS.CISCO_IOSXE, "show l2vpn evpn mac summary")
class ShowL2vpnEvpnMacSummaryParser(
    BaseParser[EvpnAddressSummary, "EvpnAddressSummaryWithNulls"]
):
    """Parse EVPN MAC address counts."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MAC, ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> EvpnAddressSummary:
        """Read the MAC summary table."""
        return parse_summary(output, "MAC")
