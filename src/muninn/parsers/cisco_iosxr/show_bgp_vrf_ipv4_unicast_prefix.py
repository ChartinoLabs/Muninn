"""Parser for 'show bgp vrf <vrf> ipv4 unicast <prefix>' on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS, IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import NeighborAddress, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp_vrf_ipv4_unicast_prefix import (
        ShowBgpVrfIpv4UnicastPrefixResultWithNulls,
    )

GroupType = Annotated[str, SchemaDoc("Update group type, such as `PE` or `CE`.")]
PeerType = Annotated[
    str, SchemaDoc("Peer type or address family from the advertisement heading.")
]
SegmentId = Annotated[str, SchemaDoc("SRv6 segment identifier.")]
NextHopAddress = Annotated[str, SchemaDoc("Next-hop address.")]
BgpPathNumber = Annotated[str, SchemaDoc("Path number from the path heading.")]


class Sid(TypedDict):
    """SRv6 information for one SID."""

    sid_type: int
    sid_description: str
    behavior: int | str
    sub_sub_tlv_count: int
    structure_type: NotRequired[int]
    structure_description: NotRequired[str]


class AdditionalHop(TypedDict):
    """Another next hop and advertising peer on the same path."""

    router_id: str
    metric: NotRequired[int]


class BgpPrefixPath(TypedDict):
    """Schema for one path to the prefix."""

    advertised_update_groups: NotRequired[list[str]]
    advertised_groups: NotRequired[dict[GroupType, list[str]]]
    advertised_peers: NotRequired[dict[PeerType, list[str]]]
    originator: NotRequired[str]
    cluster_list: NotRequired[list[str]]
    psid_type: NotRequired[str]
    sub_tlv_count: NotRequired[int]
    sids: NotRequired[dict[SegmentId, Sid]]
    additional_next_hops: NotRequired[
        dict[NextHopAddress, dict[NeighborAddress, AdditionalHop]]
    ]
    speaker: NotRequired[int]
    as_path: NotRequired[str]
    received_from_rr_client: NotRequired[bool]
    not_advertised: NotRequired[bool]
    next_hop: NotRequired[str]
    next_hop_metric: NotRequired[int]
    from_peer: NotRequired[str]
    router_id: NotRequired[str]
    received_label: NotRequired[int | str]
    origin: NotRequired[str]
    metric: NotRequired[int]
    localpref: NotRequired[int]
    weight: NotRequired[int]
    status: NotRequired[list[str]]
    received_path_id: NotRequired[int]
    local_path_id: NotRequired[int]
    version: NotRequired[int]
    community: NotRequired[str]
    extended_community: NotRequired[str]
    large_community: NotRequired[str]
    origin_as_validity: NotRequired[str]
    source_afi: NotRequired[str]
    source_vrf: NotRequired[str]
    source_rd: NotRequired[str]


class ShowBgpVrfIpv4UnicastPrefixResult(TypedDict):
    """Schema for 'show bgp vrf <vrf> ipv4 unicast <prefix>' parsed output."""

    advertised_update_groups: NotRequired[list[str]]
    advertised_groups: NotRequired[dict[GroupType, list[str]]]
    advertised_peers: NotRequired[dict[PeerType, list[str]]]
    not_in_table: NotRequired[bool]
    prefix: NotRequired[str]
    rd: NotRequired[str]
    brib_version: NotRequired[int]
    send_table_version: NotRequired[int]
    local_label: NotRequired[int | str]
    last_modified: NotRequired[str]
    paths_available: NotRequired[int]
    best_path: NotRequired[int]
    paths: NotRequired[dict[BgpPathNumber, BgpPrefixPath]]


_ENTRY_RE = re.compile(
    r"^BGP routing table entry for (?P<prefix>\S+?)"
    r"(?:, Route Distinguisher: (?P<rd>\S+))?$"
)
_SPEAKER_RE = re.compile(r"^Speaker\s+(?P<brib>\d+)\s+(?P<send>\d+)$")
_LOCAL_LABEL_RE = re.compile(r"^Local Label: (?P<label>.+)$")
_LAST_MODIFIED_RE = re.compile(r"^Last Modified: (?P<when>.+)$")
_PATHS_RE = re.compile(
    r"^Paths: \((?P<available>\d+) available(?:, best #(?P<best>\d+))?"
)
_PATH_RE = re.compile(
    r"^Path #(?P<number>\d+):(?: Received by speaker (?P<speaker>\d+)\b)?"
)
_AS_PATH_RE = re.compile(
    r"^(?P<as_path>Local|\{?\d[\d. {},]*?)(?P<rr>, \(Received from a RR-client\))?$"
)
_NEXT_HOP_RE = re.compile(
    r"^(?P<next_hop>[\da-fA-F.:]+)(?: \(metric (?P<metric>\d+)\))?"
    r" from (?P<peer>[\da-fA-F.:]+) \((?P<router_id>[\d.]+)\)"
)
_ORIGIN_RE = re.compile(r"^Origin (?P<origin>\S+?),\s*(?P<rest>.*)$")
_PATH_IDS_RE = re.compile(
    r"^Received Path ID (?P<rx>\d+), Local Path ID (?P<local>\d+), "
    r"version (?P<ver>\d+)$"
)
_SOURCE_RE = re.compile(
    r"^Source AFI: (?P<afi>.+?), Source VRF: (?P<vrf>\S+), "
    r"Source Route Distinguisher: (?P<rd>\S+)$"
)
# Update group IDs can resemble asdot numbers. Check indentation too.
_ADVERTISED_ITEM_RE = re.compile(
    r"^[\da-fA-F]*[.:][\da-fA-F.:]*(?:\s+[\da-fA-F]*[.:][\da-fA-F.:]*)*$"
)
_COMMUNITY_PREFIXES = ("Community: ", "Extended community: ", "Large Community: ")


def _origin_attributes(path: BgpPrefixPath, origin: str, rest: str) -> None:
    """Record the origin line: origin code, metric, localpref, weight, status."""
    path["origin"] = origin
    status: list[str] = []
    for item in (part.strip() for part in rest.split(",")):
        name, _, value = item.partition(" ")
        if name == "metric" and value.isdigit():
            path["metric"] = int(value)
        elif name == "localpref" and value.isdigit():
            path["localpref"] = int(value)
        elif name == "weight" and value.isdigit():
            path["weight"] = int(value)
        elif item:
            status.append(item)
    if status:
        path["status"] = status


def _next_hop(path: BgpPrefixPath, match: re.Match[str]) -> None:
    address, peer = match["next_hop"], match["peer"]
    if "next_hop" not in path:
        path["next_hop"] = address
        if match["metric"] is not None:
            path["next_hop_metric"] = int(match["metric"])
        path["from_peer"] = peer
        path["router_id"] = match["router_id"]
    elif (address, peer) != (path["next_hop"], path.get("from_peer")):
        extra = path.setdefault("additional_next_hops", {}).setdefault(address, {})
        hop = AdditionalHop(router_id=match["router_id"])
        if match["metric"] is not None:
            hop["metric"] = int(match["metric"])
        extra[peer] = hop


def _path_line(path: BgpPrefixPath, line: str) -> None:
    """Record one line of a path's detail."""
    if line == "Not advertised to any peer":
        path["not_advertised"] = True
    elif match := _NEXT_HOP_RE.match(line):
        _next_hop(path, match)
    elif (match := _ORIGIN_RE.match(line)) is not None:
        _origin_attributes(path, match["origin"], match["rest"])
    elif (match := _PATH_IDS_RE.match(line)) is not None:
        path["received_path_id"] = int(match["rx"])
        path["local_path_id"] = int(match["local"])
        path["version"] = int(match["ver"])
    elif (match := _SOURCE_RE.match(line)) is not None:
        path["source_afi"] = match["afi"]
        path["source_vrf"] = match["vrf"]
        path["source_rd"] = match["rd"]
    elif "next_hop" not in path and (match := _AS_PATH_RE.match(line)) is not None:
        path["as_path"] = (path.get("as_path", "") + " " + match["as_path"]).strip()
        if match["rr"]:
            path["received_from_rr_client"] = True
    else:
        _path_value(path, line)


def _path_value(path: BgpPrefixPath, line: str) -> None:
    """Record a labelled value line: received label, validity, communities."""
    if line.startswith("Received Label "):
        label = line.removeprefix("Received Label ")
        if label.lower() not in {"none", "-", "n/a"}:
            path["received_label"] = int(label) if label.isdecimal() else label
    elif line.startswith("Origin-AS validity: "):
        path["origin_as_validity"] = line.removeprefix("Origin-AS validity: ")
    elif line.startswith(_COMMUNITY_PREFIXES):
        _community(path, line)


def _community(path: BgpPrefixPath, line: str) -> None:
    """Record a community, extended community or large community line."""
    kind, _, value = line.partition(": ")
    if kind == "Community":
        path["community"] = (path.get("community", "") + " " + value).strip()
    elif kind == "Extended community":
        path["extended_community"] = (
            path.get("extended_community", "") + " " + value
        ).strip()
    else:
        path["large_community"] = (
            path.get("large_community", "") + " " + value
        ).strip()


def _advertisement(
    target: BgpPrefixPath | ShowBgpVrfIpv4UnicastPrefixResult, line: str
) -> list[str] | None:
    if re.fullmatch(
        r"Advertised (?:IPv4 Unicast paths )?to update-groups "
        r"\(with more than one peer\):",
        line,
    ):
        return target.setdefault("advertised_update_groups", [])
    if match := re.fullmatch(r"Advertised to (.+) update-groups \(.+\):", line):
        return target.setdefault("advertised_groups", {}).setdefault(match[1], [])
    if match := re.fullmatch(
        r"Advertised (?:to )?(.+?)(?: paths to)? peers \(.+\):", line
    ):
        return target.setdefault("advertised_peers", {}).setdefault(match[1], [])
    return None


def _advertised_item(raw: str, indent: int) -> bool:
    line = raw.strip()
    if not _ADVERTISED_ITEM_RE.fullmatch(line):
        return False
    return len(raw) - len(raw.lstrip()) > indent or all(
        ":" in item or IPV4_ADDRESS_RE.fullmatch(item) for item in line.split()
    )


def _entry_lines(output: str) -> list[str]:
    lines: list[str] = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        if lines and _continued(lines[-1].strip(), line):
            lines[-1] = lines[-1].rstrip() + " " + line
        else:
            lines.append(raw)
    return lines


def _continued(previous: str, line: str) -> bool:
    if previous.startswith("Originator: ") and previous.endswith(","):
        return bool(re.fullmatch(r"[\da-fA-F.:, ]+", line))
    if previous.startswith("Origin ") and previous.endswith(","):
        return bool(re.fullmatch(r"[\w, -]+", line))
    if previous.startswith(_COMMUNITY_PREFIXES):
        return all(re.fullmatch(r"[\w.-]+:[\w.:~-]+", item) for item in line.split())
    return False


def _srv6(path: BgpPrefixPath, line: str) -> None:
    if m := re.fullmatch(r"Originator: (\S+), Cluster list: (.+)", line):
        path.update(originator=m[1], cluster_list=m[2].split(", "))
    elif m := re.fullmatch(r"PSID-Type:(\S+), SubTLV Count:(\d+)", line):
        path.update(psid_type=m[1], sub_tlv_count=int(m[2]))
    elif m := re.fullmatch(
        r"T:(\d+)\(([^)]+)\), Sid:(\S+), Behavior:([^,]+), SS-TLV Count:(\d+)", line
    ):
        path.setdefault("sids", {})[m[3]] = Sid(
            sid_type=int(m[1]),
            sid_description=m[2],
            behavior=int(m[4]) if m[4].isdecimal() else m[4],
            sub_sub_tlv_count=int(m[5]),
        )
    elif m := re.fullmatch(r"T:(\d+)\(([^)]+)\):", line):
        if sids := path.get("sids"):
            sids[next(reversed(sids))].update(
                structure_type=int(m[1]), structure_description=m[2]
            )


@register(
    OS.CISCO_IOSXR,
    rf"show ip bgp (?P<prefix>{IPV4_ADDRESS}(?:/\d+)?)",
    doc_template="show ip bgp <prefix>",
)
@register(
    OS.CISCO_IOSXR,
    (
        r"show bgp (?P<address_family>(?:ipv[46]|vpnv[46])(?: "
        r"(?:unicast|multicast|labeled-unicast))?) "
        r"(?P<prefix>[\da-f.:]+(?:/\d+)?)"
    ),
    doc_template="show bgp <address-family> <prefix>",
)
@register(
    OS.CISCO_IOSXR,
    r"show bgp vrf (?P<vrf>\S+) ipv6 unicast (?P<prefix>[\da-f.:]+(?:/\d+)?)",
)
@register(
    OS.CISCO_IOSXR,
    r"show bgp vrf (?P<vrf>\S+) ipv4 unicast (?P<prefix>\d+\.\d+\.\d+\.\d+(?:/\d+)?)",
)
@register(
    OS.CISCO_IOSXR,
    r"show ip bgp vrf (?P<vrf>\S+) (?P<prefix>\d+\.\d+\.\d+\.\d+(?:/\d+)?)",
)
class ShowBgpVrfIpv4UnicastPrefixParser(
    BaseParser[
        ShowBgpVrfIpv4UnicastPrefixResult, "ShowBgpVrfIpv4UnicastPrefixResultWithNulls"
    ]
):
    """Parser for 'show bgp vrf <vrf> ipv4 unicast <prefix>' on Cisco IOS-XR.

    Also registered for 'show ip bgp vrf <vrf> <prefix>', which prints the
    same entry.

    Parses the BGP table entry for one prefix in a VRF: its route
    distinguisher, table versions, local label, available and best path,
    and for each path (keyed by path number) the AS path, next hop and its
    IGP metric, peer and router ID, labels, origin attributes, status
    flags, path IDs, communities and the VPN source it was imported from.
    A prefix that is not in the table returns ``not_in_table``.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING, ParserTag.BGP})

    @classmethod
    def _header_line(cls, result: ShowBgpVrfIpv4UnicastPrefixResult, line: str) -> None:
        """Record one line of the entry header, before the first path."""
        if (match := _ENTRY_RE.match(line)) is not None:
            result["prefix"] = match["prefix"]
            if match["rd"]:
                result["rd"] = match["rd"]
        elif (match := _SPEAKER_RE.match(line)) is not None:
            result["brib_version"] = int(match["brib"])
            result["send_table_version"] = int(match["send"])
        elif (match := _LOCAL_LABEL_RE.match(line)) is not None:
            label = match["label"]
            if label.lower() not in {"none", "-", "n/a"}:
                result["local_label"] = int(label) if label.isdecimal() else label
        elif (match := _LAST_MODIFIED_RE.match(line)) is not None:
            result["last_modified"] = match["when"]
        elif (match := _PATHS_RE.match(line)) is not None:
            result["paths_available"] = int(match["available"])
            if match["best"]:
                result["best_path"] = int(match["best"])

    @classmethod
    def parse(cls, output: str) -> ShowBgpVrfIpv4UnicastPrefixResult:
        """Parse 'show bgp vrf <vrf> ipv4 unicast <prefix>' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            The prefix's table entry and its paths keyed by path number.

        Raises:
            ValueError: If the output holds neither an entry nor a
                not-in-table message.
        """
        result: ShowBgpVrfIpv4UnicastPrefixResult = {}
        path: BgpPrefixPath | None = None
        items: list[str] | None = None
        indent = 0
        for raw in _entry_lines(output):
            line = raw.strip()
            if "Network not in table" in line:
                return {"not_in_table": True}
            if line.startswith("Advertised "):
                items = _advertisement(path if path is not None else result, line)
                indent = len(raw) - len(raw.lstrip())
                continue
            if items is not None and _advertised_item(raw, indent):
                items.extend(line.split())
                continue
            if (match := _PATH_RE.match(line)) is not None:
                items = None
                path = {}
                if match["speaker"]:
                    path["speaker"] = int(match["speaker"])
                result.setdefault("paths", {})[match["number"]] = path
            elif path is None:
                cls._header_line(result, line)
            else:
                if _AS_PATH_RE.fullmatch(line) or _NEXT_HOP_RE.match(line):
                    items = None
                _path_line(path, line)
                _srv6(path, line)

        if "prefix" not in result:
            msg = "No BGP routing table entry found in output"
            raise ValueError(msg)
        return result
