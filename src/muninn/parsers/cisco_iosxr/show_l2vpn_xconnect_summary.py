"""Parser for 'show l2vpn xconnect summary location' on Cisco IOS-XR.

Parses the L2VPN xconnect summary output which displays aggregate counts
for xconnect groups, xconnect states (up/down/unresolved/partially-programmed),
xconnect types (AC-PW/AC-AC/PW-PW), MP2MP xconnects, CE connections, and
backup PW/interface statistics.
"""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_l2vpn_xconnect_summary import (
        ShowL2vpnXconnectSummaryResultWithNulls,
    )


class XconnectStates(TypedDict):
    """Xconnect state counts."""

    up: int
    down: int
    unresolved: int
    partially_programmed: int


class XconnectTypes(TypedDict):
    """Xconnect type counts."""

    ac_pw: int
    ac_ac: int
    pw_pw: int
    monitor_session_pw: int


class XconnectAcTypes(TypedDict):
    """Xconnect AC sub-type counts."""

    ac_ip_tunnel: int
    ac_vlan_aware: int


class Mp2mpXconnects(TypedDict):
    """MP2MP xconnect summary."""

    total: int
    up: NotRequired[int]
    down: NotRequired[int]
    advertised: NotRequired[int]
    non_advertised: NotRequired[int]


class CeConnections(TypedDict):
    """CE connection summary."""

    total: int
    advertised: NotRequired[int]
    non_advertised: NotRequired[int]


class BackupPw(TypedDict):
    """Backup PW statistics."""

    configured: NotRequired[int]
    up: NotRequired[int]
    down: NotRequired[int]
    admin_down: NotRequired[int]
    unresolved: NotRequired[int]
    standby: NotRequired[int]
    standby_ready: NotRequired[int]


class BackupInterface(TypedDict):
    """Backup interface statistics."""

    configured: NotRequired[int]
    up: NotRequired[int]
    down: NotRequired[int]
    admin_down: NotRequired[int]
    unresolved: NotRequired[int]
    standby: NotRequired[int]


class ShowL2vpnXconnectSummaryResult(TypedDict):
    """Schema for 'show l2vpn xconnect summary location' parsed output."""

    number_of_groups: NotRequired[int]
    number_of_xconnects: NotRequired[int]
    xconnect_states: NotRequired[XconnectStates]
    xconnect_types: NotRequired[XconnectTypes]
    xconnect_ac_types: NotRequired[XconnectAcTypes]
    number_of_admin_down_segments: NotRequired[int]
    mp2mp_xconnects: NotRequired[Mp2mpXconnects]
    ce_connections: NotRequired[CeConnections]
    backup_pw: NotRequired[BackupPw]
    backup_interface: NotRequired[BackupInterface]


# --- Regex patterns ---

_NUM_GROUPS_RE = re.compile(r"Number of groups:\s*(?P<count>\d+)")
_NUM_XCONNECTS_RE = re.compile(r"Number of xconnects:\s*(?P<count>\d+)")
_XCONNECT_STATES_RE = re.compile(
    r"Up:\s*(?P<up>\d+)\s+Down:\s*(?P<down>\d+)\s+"
    r"Unresolved:\s*(?P<unresolved>\d+)\s+Partially-programmed:\s*(?P<partial>\d+)"
)
_XCONNECT_TYPES_RE = re.compile(
    r"AC-PW:\s*(?P<ac_pw>\d+)\s+AC-AC:\s*(?P<ac_ac>\d+)\s+"
    r"PW-PW:\s*(?P<pw_pw>\d+)\s+Monitor-Session-PW:\s*(?P<mon>\d+)"
)
_AC_SUBTYPES_RE = re.compile(
    r"AC-IP Tunnel:\s*(?P<ip_tunnel>\d+),\s*AC-VlanAware:\s*(?P<vlan_aware>\d+)"
)
_ADMIN_DOWN_RE = re.compile(r"Number of Admin Down segments:\s*(?P<count>\d+)")
_MP2MP_TOTAL_RE = re.compile(r"Number of MP2MP xconnects:\s*(?P<count>\d+)")
_MP2MP_STATES_RE = re.compile(r"Up\s+(?P<up>\d+)\s+Down\s+(?P<down>\d+)")
_CE_CONNECTIONS_RE = re.compile(r"Number of CE Connections:\s*(?P<count>\d+)")
_ADVERTISED_RE = re.compile(
    r"Advertised:\s*(?P<adv>\d+)\s+Non-Advertised:\s*(?P<non_adv>\d+)"
)

# Backup section key-value lines: "  Configured   : 0"
_BACKUP_KV_RE = re.compile(r"^\s*(?P<key>[\w ]+?)\s*:\s*(?P<value>\d+)\s*$")


def _parse_backup_section(lines: list[str], start_idx: int) -> dict[str, int]:
    """Parse a backup section (PW or Interface) starting after the header line.

    Returns a dict mapping normalized key names to integer values.
    """
    result: dict[str, int] = {}
    for line in lines[start_idx:]:
        m = _BACKUP_KV_RE.match(line)
        if m:
            key = m.group("key").strip().lower().replace(" ", "_")
            result[key] = int(m.group("value"))
        elif line.strip() and not _BACKUP_KV_RE.match(line):
            # Non-matching non-empty line means we left the section
            break
    return result


@register(
    OS.CISCO_IOSXR,
    r"show l2vpn xconnect summary location (?P<location>\S+)",
)
class ShowL2vpnXconnectSummaryParser(
    BaseParser[
        "ShowL2vpnXconnectSummaryResult", "ShowL2vpnXconnectSummaryResultWithNulls"
    ],
):
    """Parser for 'show l2vpn xconnect summary location' on IOS-XR.

    Parses L2VPN xconnect summary counters including group counts,
    xconnect states, types, MP2MP info, CE connections, and backup
    PW/interface statistics.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> "ShowL2vpnXconnectSummaryResult":
        """Parse 'show l2vpn xconnect summary location' output.

        Args:
            output: Raw CLI output from the command.

        Returns:
            Parsed L2VPN xconnect summary data.

        Raises:
            ValueError: If required summary data cannot be found.
        """
        lines = output.splitlines()

        number_of_groups = cls._parse_single_count(lines, _NUM_GROUPS_RE)
        number_of_xconnects = cls._parse_single_count(lines, _NUM_XCONNECTS_RE)
        xconnect_states = cls._parse_xconnect_states(lines)
        xconnect_types = cls._parse_xconnect_types(lines)
        xconnect_ac_types = cls._parse_xconnect_ac_types(lines)
        admin_down_segments = cls._parse_single_count(lines, _ADMIN_DOWN_RE)
        mp2mp = cls._parse_mp2mp_xconnects(lines)
        ce_connections = cls._parse_ce_connections(lines)
        backup_pw = cls._parse_backup_pw(lines)
        backup_interface = cls._parse_backup_interface(lines)

        fields: dict[str, object] = {
            "number_of_groups": number_of_groups,
            "number_of_xconnects": number_of_xconnects,
            "xconnect_states": xconnect_states,
            "xconnect_types": xconnect_types,
            "xconnect_ac_types": xconnect_ac_types,
            "number_of_admin_down_segments": admin_down_segments,
            "mp2mp_xconnects": mp2mp,
            "ce_connections": ce_connections,
            "backup_pw": backup_pw,
            "backup_interface": backup_interface,
        }
        result = cast(
            ShowL2vpnXconnectSummaryResult,
            {
                key: value
                for key, value in fields.items()
                if value is not None and value != {}
            },
        )

        return result

    @staticmethod
    def _parse_single_count(lines: list[str], pattern: re.Pattern[str]) -> int | None:
        """Extract a single integer count from the first matching line."""
        for line in lines:
            m = pattern.search(line)
            if m:
                return int(m.group("count"))
        return None

    @staticmethod
    def _parse_xconnect_states(lines: list[str]) -> XconnectStates | None:
        """Parse xconnect state counters."""
        for line in lines:
            m = _XCONNECT_STATES_RE.search(line)
            if m:
                return {
                    "up": int(m.group("up")),
                    "down": int(m.group("down")),
                    "unresolved": int(m.group("unresolved")),
                    "partially_programmed": int(m.group("partial")),
                }
        return None

    @staticmethod
    def _parse_xconnect_types(lines: list[str]) -> XconnectTypes | None:
        """Parse xconnect type counters."""
        for line in lines:
            m = _XCONNECT_TYPES_RE.search(line)
            if m:
                return {
                    "ac_pw": int(m.group("ac_pw")),
                    "ac_ac": int(m.group("ac_ac")),
                    "pw_pw": int(m.group("pw_pw")),
                    "monitor_session_pw": int(m.group("mon")),
                }
        return None

    @staticmethod
    def _parse_xconnect_ac_types(lines: list[str]) -> XconnectAcTypes | None:
        """Parse AC sub-type counters."""
        for line in lines:
            m = _AC_SUBTYPES_RE.search(line)
            if m:
                return {
                    "ac_ip_tunnel": int(m.group("ip_tunnel")),
                    "ac_vlan_aware": int(m.group("vlan_aware")),
                }
        return None

    @staticmethod
    def _parse_mp2mp_xconnects(lines: list[str]) -> Mp2mpXconnects | None:
        """Parse MP2MP xconnect section."""
        result: Mp2mpXconnects | None = None

        for line in lines:
            m = _MP2MP_TOTAL_RE.search(line)
            if m:
                if result is None:
                    result = Mp2mpXconnects(total=int(m.group("count")))
                else:
                    result["total"] = int(m.group("count"))
                continue

            if result is None:
                continue
            if _CE_CONNECTIONS_RE.search(line):
                break
            if (m := _MP2MP_STATES_RE.search(line)) and "up" not in result:
                result["up"] = int(m.group("up"))
                result["down"] = int(m.group("down"))
            elif m := _ADVERTISED_RE.search(line):
                result["advertised"] = int(m.group("adv"))
                result["non_advertised"] = int(m.group("non_adv"))
            if "up" in result and "advertised" in result:
                break

        return result

    @staticmethod
    def _parse_ce_connections(lines: list[str]) -> CeConnections | None:
        """Parse CE connections section."""
        result: CeConnections | None = None

        for line in lines:
            m = _CE_CONNECTIONS_RE.search(line)
            if m:
                result = CeConnections(total=int(m.group("count")))
                continue

            if result is not None:
                if _MP2MP_TOTAL_RE.search(line):
                    break
                m = _ADVERTISED_RE.search(line)
                if m:
                    result["advertised"] = int(m.group("adv"))
                    result["non_advertised"] = int(m.group("non_adv"))
                    break

        return result

    @classmethod
    def _parse_backup_pw(cls, lines: list[str]) -> BackupPw | None:
        """Parse Backup PW section."""
        for i, line in enumerate(lines):
            if line.strip().startswith("Backup PW:"):
                raw = _parse_backup_section(lines, i + 1)
                return cast(
                    BackupPw,
                    {
                        key: value
                        for key, value in raw.items()
                        if key in BackupPw.__annotations__
                    },
                )
        return None

    @classmethod
    def _parse_backup_interface(cls, lines: list[str]) -> BackupInterface | None:
        """Parse Backup Interface section."""
        for i, line in enumerate(lines):
            if line.strip().startswith("Backup Interface:"):
                raw = _parse_backup_section(lines, i + 1)
                return cast(
                    BackupInterface,
                    {
                        key: value
                        for key, value in raw.items()
                        if key in BackupInterface.__annotations__
                    },
                )
        return None
