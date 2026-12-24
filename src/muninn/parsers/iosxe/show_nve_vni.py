"""Parser for 'show nve vni' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_nve_vni import ShowNveVniResultWithNulls


Vni = Annotated[str, SchemaDoc("VXLAN network identifier.")]


class NveVniEntry(TypedDict):
    """Schema for a single NVE VNI entry."""

    interface: str
    vni: int
    vni_state: str
    mode: str
    cfg: str
    multicast_group: NotRequired[str]
    vlan: NotRequired[int]
    bridge_domain: NotRequired[int]
    vrf: NotRequired[str]


class ShowNveVniResult(TypedDict):
    """Schema for 'show nve vni' parsed output."""

    vnis: dict[Vni, NveVniEntry]


def _normalize(value: str | None) -> str | None:
    """Normalize sentinel values to None."""
    if value is None:
        return None
    value = value.strip()
    if not value or value in ("--", "N/A"):
        return None
    return value


@register(OS.CISCO_IOSXE, r"show nve vni (?P<vni>\d+)")
@register(OS.CISCO_IOSXE, "show nve vni")
class ShowNveVniParser(BaseParser[ShowNveVniResult, "ShowNveVniResultWithNulls"]):
    """Parser for 'show nve vni' command.

    Example output:
        Interface  VNI        Multicast-group VNI state  Mode  VLAN  cfg vrf
        nve1       30000      N/A             BD Down/Re L3CP  N/A   CLI red
        nve1       20011      N/A             Up         L2CP  11    CLI N/A

    Routers print a ``BD`` column where switches print ``VLAN``.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VXLAN})

    # Match data rows: interface, VNI, multicast-group, VNI state, mode,
    # VLAN/BD, cfg, vrf.
    # VNI state can be multi-word (e.g. "BD Down/Re") so we capture up to the
    # mode token (L2CP/L3CP/L2DP/L3DP etc).
    _ROW_PATTERN = re.compile(
        r"^(?P<interface>\S+)\s+"
        r"(?P<vni>\d+)\s+"
        r"(?P<mcast>\S+)\s+"
        r"(?P<vni_state>.+?)\s+"
        r"(?P<mode>L[23][CD]P)\s+"
        r"(?P<segment>\S+)\s+"
        r"(?P<cfg>\S+)\s+"
        r"(?P<vrf>\S+)\s*$"
    )

    @classmethod
    def _is_header_line(cls, line: str) -> bool:
        """Check if a line is a table header."""
        return "VNI" in line and "Multicast" in line

    @classmethod
    def _build_entry(cls, match: re.Match[str], has_bd: bool) -> NveVniEntry:
        """Build an NveVniEntry from a regex match."""
        segment_raw = _normalize(match.group("segment"))
        mcast_raw = _normalize(match.group("mcast"))
        vrf_raw = _normalize(match.group("vrf"))

        entry: NveVniEntry = {
            "interface": match.group("interface"),
            "vni": int(match.group("vni")),
            "vni_state": match.group("vni_state").strip(),
            "mode": match.group("mode"),
            "cfg": match.group("cfg"),
        }

        if mcast_raw:
            entry["multicast_group"] = mcast_raw
        if segment_raw:
            entry["bridge_domain" if has_bd else "vlan"] = int(segment_raw)
        if vrf_raw:
            entry["vrf"] = vrf_raw

        return entry

    @classmethod
    def parse(cls, output: str) -> ShowNveVniResult:
        """Parse 'show nve vni' output.

        Args:
            output: Raw CLI output from 'show nve vni' command.

        Returns:
            Parsed NVE VNI data keyed by VNI number.

        Raises:
            ValueError: If no VNI entries found in output.
        """
        vnis: dict[str, NveVniEntry] = {}
        has_bd = False

        for line in output.splitlines():
            line = line.strip()
            if cls._is_header_line(line):
                has_bd = "BD" in line.split()
                continue

            match = cls._ROW_PATTERN.match(line)
            if match:
                vni_id = match.group("vni")
                vnis[vni_id] = cls._build_entry(match, has_bd)

        if not vnis:
            msg = "No NVE VNI entries found in output"
            raise ValueError(msg)

        return ShowNveVniResult(vnis=vnis)
