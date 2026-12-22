"""Parser for 'show vpc' command on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, Any, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_vpc import ShowVpcResultWithNulls

PeerLinkId = Annotated[str, SchemaDoc("vPC peer link ID.")]
MemberId = Annotated[str, SchemaDoc("vPC member ID.")]


class PeerLinkEntry(TypedDict):
    """Schema for a single vPC peer-link entry."""

    port: str
    status: str
    active_vlans: NotRequired[str]


class VpcMember(TypedDict):
    """Local port and health of a member vPC."""

    port: str
    status: str
    consistency: str


class ShowVpcResult(TypedDict):
    """Schema for 'show vpc' parsed output on NX-OS."""

    domain_id: NotRequired[int]
    peer_status: NotRequired[str]
    keepalive_status: NotRequired[str]
    configuration_consistency_status: NotRequired[str]
    per_vlan_consistency_status: NotRequired[str]
    vpc_role: NotRequired[str]
    number_of_vpcs: NotRequired[int]
    peer_gateway: NotRequired[str]
    dual_active_excluded_vlans: NotRequired[str]
    graceful_consistency_check: NotRequired[str]
    auto_recovery_status: NotRequired[str]
    delay_restore_status: NotRequired[str]
    delay_restore_svi_status: NotRequired[str]
    type_2_consistency_status: NotRequired[str]
    configuration_inconsistency_reason: NotRequired[str]
    type_2_inconsistency_reason: NotRequired[str]
    operational_layer3_peer_router: NotRequired[str]
    peer_links: NotRequired[dict[PeerLinkId, PeerLinkEntry]]
    fabric_peer_link_status: NotRequired[str]
    members: NotRequired[dict[MemberId, VpcMember]]
    members_up: NotRequired[int]


# Peer-link table entry pattern
# id   Port   Status Active vlans
# 1    Po12   down   -
_PEER_LINK_ENTRY_RE = re.compile(r"^(\d+)\s+(Po\S+)\s+(\S+)\s+(.*?)\s*$")

# Mapping of (regex_pattern, result_key, value_converter) for key-value fields.
# The converter transforms the captured group(1) into the stored value.
_STR = str
_INT = int

_KV_PATTERNS: list[tuple[re.Pattern[str], str, type]] = [
    (re.compile(r"^vPC domain id\s*:\s*(\d+)"), "domain_id", _INT),
    (re.compile(r"^Peer status\s*:\s*(.+?)\s*$"), "peer_status", _STR),
    (
        re.compile(r"^vPC keep-alive status\s*:\s*(.+?)\s*$"),
        "keepalive_status",
        _STR,
    ),
    (
        re.compile(r"^Configuration consistency status\s*:\s*(.+?)\s*$"),
        "configuration_consistency_status",
        _STR,
    ),
    (
        re.compile(r"^Per-vlan consistency status\s*:\s*(.+?)\s*$"),
        "per_vlan_consistency_status",
        _STR,
    ),
    (
        re.compile(r"^Configuration inconsistency reason\s*:\s*(.+?)\s*$"),
        "configuration_inconsistency_reason",
        _STR,
    ),
    (
        re.compile(r"^Type-2 consistency status\s*:\s*(.+?)\s*$"),
        "type_2_consistency_status",
        _STR,
    ),
    (
        re.compile(r"^Type-2 inconsistency reason\s*:\s*(.+?)\s*$"),
        "type_2_inconsistency_reason",
        _STR,
    ),
    (re.compile(r"^vPC role\s*:\s*(.+?)\s*$"), "vpc_role", _STR),
    (
        re.compile(r"^Number of vPCs configured\s*:\s*(\d+)"),
        "number_of_vpcs",
        _INT,
    ),
    (re.compile(r"^Peer Gateway\s*:\s*(.+?)\s*$"), "peer_gateway", _STR),
    (
        re.compile(r"^Dual-active excluded VLANs\s*:\s*(.+?)\s*$"),
        "dual_active_excluded_vlans",
        _STR,
    ),
    (
        re.compile(r"^Graceful Consistency Check\s*:\s*(.+?)\s*$"),
        "graceful_consistency_check",
        _STR,
    ),
    (
        re.compile(r"^Auto-recovery status\s*:\s*(.+?)\s*$"),
        "auto_recovery_status",
        _STR,
    ),
    (
        re.compile(r"^Delay-restore status\s*:\s*(.+?)\s*$"),
        "delay_restore_status",
        _STR,
    ),
    (
        re.compile(r"^Delay-restore SVI status\s*:\s*(.+?)\s*$"),
        "delay_restore_svi_status",
        _STR,
    ),
    (
        # ACI switches print "Operational Layer3 Peer" without "-router".
        re.compile(r"^Operational Layer3 Peer(?:-router)?\s*:\s*(.+?)\s*$"),
        "operational_layer3_peer_router",
        _STR,
    ),
]


def _try_kv_match(stripped: str, result: dict[str, Any]) -> bool:
    """Try to match a line against all key-value patterns.

    Returns True if a match was found.
    """
    for pattern, key, converter in _KV_PATTERNS:
        m = pattern.match(stripped)
        if m:
            raw = m.group(1)
            if key == "dual_active_excluded_vlans":
                val = raw.strip()
                if val not in ("", "-"):
                    result[key] = val
                return True
            result[key] = converter(raw)
            return True
    return False


def _parse_peer_link_line(stripped: str) -> tuple[str, PeerLinkEntry] | None:
    """Parse a peer-link table entry line.

    Returns (link_id, entry) tuple or None if the line does not match.
    """
    m = _PEER_LINK_ENTRY_RE.match(stripped)
    if not m:
        return None

    link_id = m.group(1)
    active_vlans = m.group(4).strip()

    entry: PeerLinkEntry = {
        "port": canonical_interface_name(m.group(2), os=OS.CISCO_NXOS),
        "status": m.group(3),
    }
    if active_vlans and active_vlans != "-":
        entry["active_vlans"] = active_vlans

    return (link_id, entry)


def _parse_members(lines: str) -> dict[str, VpcMember]:
    """Read the distinct member table, including wrapped consistency text."""
    members: dict[str, VpcMember] = {}
    rows = lines.splitlines()
    for index, line in enumerate(rows):
        match = re.match(r"^\s*(\d+)\s+(Po\d+)\s+(\S+)\s+(\S+)", line)
        if not match:
            continue
        member_id, port, status, consistency = match.groups()
        if member_id in members:
            raise ValueError(f"Repeated vPC member ID: {member_id}")
        if consistency == "Not" and index + 1 < len(rows):
            if rows[index + 1].lstrip().startswith("Applicable"):
                consistency = "Not Applicable"
        members[member_id] = VpcMember(
            port=canonical_interface_name(port, os=OS.CISCO_NXOS),
            status=status,
            consistency=consistency,
        )
    return members


@register(OS.CISCO_ACI, "show vpc")
@register(OS.CISCO_NXOS, "show vpc")
class ShowVpcParser(BaseParser["ShowVpcResult", "ShowVpcResultWithNulls"]):
    """Parser for 'show vpc' command on NX-OS.

    Parses vPC domain status, peer-link information, and vPC member ports.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPC})

    @classmethod
    def parse(cls, output: str) -> ShowVpcResult:
        """Parse 'show vpc' output on NX-OS.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed vPC status and peer-link information.
        """
        # No domain_id default: a switch without a vPC domain prints
        # "vPC domain id : Not configured", and the key is then omitted.
        result: dict[str, Any] = {}
        peer_links: dict[str, PeerLinkEntry] = {}

        # The ACI peer link runs over the fabric, with a blank Port column.
        # Member IDs have their own namespace and can equal a peer-link ID.
        sections = re.split(r"(?im)^\s*vPC status\s*$", output, maxsplit=1)
        for line in sections[0].splitlines():
            stripped = line.strip()
            if not stripped:
                continue

            if _try_kv_match(stripped, result):
                continue

            if fabric := re.fullmatch(r"\d+\s+(up|down)\s+-", stripped):
                result["fabric_peer_link_status"] = fabric[1]
                continue

            parsed = _parse_peer_link_line(stripped)
            if parsed:
                link_id, entry = parsed
                peer_links[link_id] = entry

        if peer_links:
            result["peer_links"] = peer_links

        if len(sections) == 2 and (members := _parse_members(sections[1])):
            result["members"] = members
            result["members_up"] = sum(m["status"] == "up" for m in members.values())
        if not any(
            result.get(k)
            for k in ("peer_status", "peer_links", "members", "fabric_peer_link_status")
        ):
            raise ValueError("Missing vPC status")
        return cast(ShowVpcResult, result)
