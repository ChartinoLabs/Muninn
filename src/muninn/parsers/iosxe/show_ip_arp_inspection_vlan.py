"""Parse IOS-XE show ip arp inspection vlan output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_arp_inspection_vlan import (
        ShowIpArpInspectionVlanResultWithNulls,
    )


class VlanEntry(TypedDict, total=False):
    """Inspection and logging settings."""

    configuration: str
    operation: str
    acl_logging: str
    dhcp_logging: str
    probe_logging: str


class ShowIpArpInspectionVlanResult(TypedDict):
    """Validation settings and per-VLAN inspection."""

    source_mac_validation: NotRequired[str]
    destination_mac_validation: NotRequired[str]
    ip_address_validation: NotRequired[str]
    vlans: dict[VlanId, VlanEntry]


_VALIDATION = re.compile(
    r"(Source Mac|Destination Mac|IP Address) Validation\s*:\s*(\S+)"
)


def _store_validation(
    result: ShowIpArpInspectionVlanResult, match: re.Match[str]
) -> None:
    if match[1] == "Source Mac":
        result["source_mac_validation"] = match[2]
    elif match[1] == "Destination Mac":
        result["destination_mac_validation"] = match[2]
    else:
        result["ip_address_validation"] = match[2]


@register(OS.CISCO_IOSXE, r"show ip arp inspection vlan (?P<vlan>\d+)")
class ShowIpArpInspectionVlanParser(
    BaseParser[ShowIpArpInspectionVlanResult, "ShowIpArpInspectionVlanResultWithNulls"]
):
    """Parse show ip arp inspection vlan."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> ShowIpArpInspectionVlanResult:
        """Extract show ip arp inspection vlan data."""
        result: ShowIpArpInspectionVlanResult = {"vlans": {}}
        columns: tuple[str, ...] = ()
        seen: set[tuple[str, str]] = set()
        for raw in output.splitlines():
            line = " ".join(raw.split())
            if match := _VALIDATION.fullmatch(line):
                _store_validation(result, match)
            elif line.startswith("Vlan Configuration"):
                columns = ("configuration", "operation")
            elif line.startswith("Vlan ACL Logging"):
                columns = ("acl_logging", "dhcp_logging", "probe_logging")
            elif columns and re.match(r"^\d+(?: |$)", line):
                vlan, *fields = line.split()
                key = (vlan, columns[0])
                if key in seen:
                    raise ValueError(f"Repeated VLAN row: {line}")
                seen.add(key)
                entry = result["vlans"].setdefault(vlan, {})
                for name, value in zip(columns, fields, strict=True):
                    if value.lower() not in {"n/a", "-", "none"}:
                        cast(dict[str, str], entry)[name] = value
        if not result["vlans"]:
            raise ValueError("No VLAN inspection rows")
        return result
