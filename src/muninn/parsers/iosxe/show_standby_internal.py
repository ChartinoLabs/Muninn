"""Parser for 'show standby internal' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_unset
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_standby_internal import (
        ShowStandbyInternalResultWithNulls,
    )

HashIndex = Annotated[str, SchemaDoc("Virtual IP hash table index.")]
MacIndex = Annotated[str, SchemaDoc("MAC address table index.")]


class VirtualIpEntry(TypedDict):
    """Schema for a virtual IP hash table entry."""

    ip: str
    interface: str
    group: int


class MacAddressEntry(TypedDict):
    """Schema for a MAC address table entry."""

    interface: str
    mac_address: str
    group: int


class VirtualIpHashTable(TypedDict):
    """Schema for the virtual IP hash tables."""

    ipv4: NotRequired[dict[HashIndex, VirtualIpEntry]]
    ipv6: NotRequired[dict[HashIndex, VirtualIpEntry]]


class ShowStandbyInternalResult(TypedDict):
    """Schema for 'show standby internal' parsed output."""

    hsrp_common_process_state: str
    global_config: NotRequired[str]
    msgq_size: NotRequired[int]
    msgq_max_size: NotRequired[int]
    hsrp_ipv4_process_state: str
    hsrp_ipv6_process_state: str
    hsrp_timer_wheel_state: str
    hsrp_ha_state: str
    v3_to_v4_transform: str
    virtual_ip_hash_table: NotRequired[VirtualIpHashTable]
    mac_address_table: NotRequired[dict[MacIndex, MacAddressEntry]]


_COMMON_PROCESS = re.compile(
    r"^HSRP\s+common\s+process\s+(?P<state>.+)$", re.IGNORECASE
)
_MSGQ = re.compile(
    r"^MsgQ\s+size\s+(?P<size>\d+),\s*max\s+(?P<max>\d+)$", re.IGNORECASE
)
_IPV4_PROCESS = re.compile(r"^HSRP\s+IPv4\s+process\s+(?P<state>.+)$", re.IGNORECASE)
_IPV6_PROCESS = re.compile(r"^HSRP\s+IPv6\s+process\s+(?P<state>.+)$", re.IGNORECASE)
_TIMER_WHEEL = re.compile(r"^HSRP\s+Timer\s+wheel\s+(?P<state>.+)$", re.IGNORECASE)
_HA_LINE = re.compile(
    r"^HSRP\s+HA\s+(?P<ha_state>\S+),\s*v3\s+to\s+v4\s+transform\s+(?P<transform>\S+)$",
    re.IGNORECASE,
)
_VIP_SECTION_HEADER = re.compile(
    r"^HSRP\s+virtual\s+(?P<af>IPv6|IP)\s+Hash\s+Table", re.IGNORECASE
)
_VIP_ROW = re.compile(
    r"^(?P<hash>\d+)\s+(?P<ip>\S+)\s+(?P<intf>\S+)\s+Grp\s+(?P<group>\d+)$"
)
_MAC_SECTION_HEADER = re.compile(r"^HSRP\s+MAC\s+Address\s+Table$", re.IGNORECASE)
_MAC_HASH_ROW = re.compile(rf"^(?P<hash>\d+)\s+(?P<intf>\S+)\s+(?P<mac>{MAC_ADDRESS})$")
_MAC_GRP_ROW = re.compile(r"^\S+\s+Grp\s+(?P<group>\d+)$")


_GLOBAL_CONFIG = re.compile(r"^Global\s+Confg:\s*(\S+)$")
_STATUS_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (_COMMON_PROCESS, "hsrp_common_process_state"),
    (_IPV4_PROCESS, "hsrp_ipv4_process_state"),
    (_IPV6_PROCESS, "hsrp_ipv6_process_state"),
    (_TIMER_WHEEL, "hsrp_timer_wheel_state"),
)


def _parse_status_lines(lines: list[str], result: dict[str, object]) -> None:
    """Read status fields even when diagnostics interrupt the header."""
    for line in lines:
        if m := _GLOBAL_CONFIG.match(line):
            if not is_unset(m[1]):
                result["global_config"] = m[1]
        elif m := _MSGQ.match(line):
            result["msgq_size"] = int(m.group("size"))
            result["msgq_max_size"] = int(m.group("max"))
        elif m := _HA_LINE.match(line):
            result["hsrp_ha_state"] = m.group("ha_state")
            result["v3_to_v4_transform"] = m.group("transform")
        else:
            for pattern, field in _STATUS_PATTERNS:
                if m := pattern.match(line):
                    result[field] = m.group("state")
                    break


def _parse_tables(lines: list[str], result: dict[str, object]) -> None:
    """Only table headings change the destination of subsequent rows."""
    vip_table: VirtualIpHashTable = {}
    mac_entries: dict[str, MacAddressEntry] = {}
    section = ""
    pending = None
    for line in lines:
        if m := _VIP_SECTION_HEADER.match(line):
            section = "ipv6" if m["af"].upper() == "IPV6" else "ipv4"
        elif _MAC_SECTION_HEADER.match(line):
            section = "mac"
            result["mac_address_table"] = mac_entries
        elif section == "mac":
            if m := _MAC_HASH_ROW.match(line):
                pending = m
            elif pending and (m := _MAC_GRP_ROW.match(line)):
                mac_entries[pending["hash"]] = MacAddressEntry(
                    interface=canonical_interface_name(
                        pending["intf"], os=OS.CISCO_IOSXE
                    ),
                    mac_address=pending["mac"],
                    group=int(m["group"]),
                )
                pending = None
        elif section and (m := _VIP_ROW.match(line)):
            vip_table.setdefault(section, {})[m["hash"]] = VirtualIpEntry(
                ip=m["ip"],
                interface=canonical_interface_name(m["intf"], os=OS.CISCO_IOSXE),
                group=int(m["group"]),
            )
    if vip_table:
        result["virtual_ip_hash_table"] = vip_table


_REQUIRED_FIELDS = (
    "hsrp_common_process_state",
    "hsrp_ipv4_process_state",
    "hsrp_ipv6_process_state",
    "hsrp_timer_wheel_state",
    "hsrp_ha_state",
    "v3_to_v4_transform",
)


def _validate_result(result: dict[str, object]) -> None:
    """Raise ValueError if any required fields are missing."""
    missing = [f for f in _REQUIRED_FIELDS if f not in result]
    if missing:
        msg = f"Missing required fields: {', '.join(missing)}"
        raise ValueError(msg)


@register(OS.CISCO_IOSXE, "show standby internal")
class ShowStandbyInternalParser(
    BaseParser[ShowStandbyInternalResult, "ShowStandbyInternalResultWithNulls"]
):
    """Parser for 'show standby internal' command.

    Example output:
        HSRP common process not running
          MsgQ size 0, max 0
        HSRP IPv4 process not running
        HSRP Timer wheel running
        HSRP HA capable, v3 to v4 transform disabled
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.FHRP})

    @classmethod
    def parse(cls, output: str) -> ShowStandbyInternalResult:
        """Parse 'show standby internal' output.

        Args:
            output: Raw CLI output from 'show standby internal' command.

        Returns:
            Parsed data.

        Raises:
            ValueError: If the output cannot be parsed.
        """
        lines = [line.strip() for line in output.splitlines()]
        result: dict[str, object] = {}

        _parse_status_lines(lines, result)
        _parse_tables(lines, result)
        _validate_result(result)

        return cast(ShowStandbyInternalResult, result)
