"""Parser for 'show bgp vrf <vrf> ipv4 unicast <prefix>' on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS, IPV4_ADDRESS_RE, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import NeighborAddress, SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new, fields, placeholder
from ._igp_lines import MISSING, Lines

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp_vrf_ipv4_unicast_prefix import (
        DetailResultWithNulls,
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


class _PathAttributes(TypedDict):
    """Schema for one path to the prefix."""

    advertised_address_family: NotRequired[str]
    advertised_update_groups: NotRequired[list[str]]
    advertised_groups: NotRequired[dict[GroupType, list[str]]]
    advertised_peers: NotRequired[dict[PeerType, list[str]]]
    originator: NotRequired[str]
    cluster_list: NotRequired[list[str]]
    psid_type: NotRequired[str]
    sub_tlv_count: NotRequired[int]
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


class Dampening(TypedDict, total=False):
    """Suppression reason and per-path dampening statistics."""

    suppression_reason: str
    penalty: int
    flaps: int
    duration: str
    reuse: str
    half_life: str
    suppress_value: int
    reuse_value: int
    maximum_suppress_time: str


class BgpPrefixPath(_PathAttributes):
    """Schema for one path to the prefix."""

    dampening: NotRequired[Dampening]
    connector_type: NotRequired[int]
    connector_value: NotRequired[str]
    sids: NotRequired[dict[SegmentId, Sid]]
    additional_next_hops: NotRequired[
        dict[NextHopAddress, dict[NeighborAddress, AdditionalHop]]
    ]


class _PrefixAttributes(TypedDict):
    """Schema for 'show bgp vrf <vrf> ipv4 unicast <prefix>' parsed output."""

    advertised_address_family: NotRequired[str]
    advertised_update_groups: NotRequired[list[str]]
    advertised_groups: NotRequired[dict[GroupType, list[str]]]
    advertised_peers: NotRequired[dict[PeerType, list[str]]]
    not_advertised: NotRequired[bool]
    prefix: NotRequired[str]
    rd: NotRequired[str]
    brib_version: NotRequired[int]
    send_table_version: NotRequired[int]
    last_modified: NotRequired[str]
    paths_available: NotRequired[int]
    best_path: NotRequired[int]


class ShowBgpVrfIpv4UnicastPrefixResult(_PrefixAttributes):
    """Schema for 'show bgp vrf <vrf> ipv4 unicast <prefix>' parsed output."""

    not_in_table: NotRequired[bool]
    local_label: NotRequired[int | str]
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


_DAMPENING = (
    r"Dampinfo: penalty (?P<n_penalty>\S+), flapped (?P<n_flaps>\S+) times in "
    r"(?P<duration>\S+), reuse in (?P<reuse>\S+)",
    r"half life (?P<half_life>\S+), suppress value (?P<n_suppress_value>\S+), "
    r"reuse value (?P<n_reuse_value>\S+)",
    r"Maximum suppress time (?P<maximum_suppress_time>\S+)",
)


def _dampening(path: BgpPrefixPath, line: str) -> None:
    if line.startswith(("Dampinfo:", "half life ", "Maximum suppress time ")):
        info = path.get("dampening", Dampening())
        if not fields(info, line, _DAMPENING):
            raise ValueError(line)
        if info:
            path["dampening"] = info


def _as_path(path: BgpPrefixPath, line: str) -> bool:
    suppression = re.fullmatch(r"(.+), \((suppressed [^)]+)\)", line)
    if not (match := _AS_PATH_RE.fullmatch(suppression[1] if suppression else line)):
        return False
    path["as_path"] = (path.get("as_path", "") + " " + match["as_path"]).strip()
    if suppression:
        path.setdefault("dampening", {})["suppression_reason"] = suppression[2]
    if match["rr"]:
        path["received_from_rr_client"] = True
    return True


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
    elif "next_hop" not in path and _as_path(path, line):
        return
    else:
        _path_value(path, line)
        _dampening(path, line)


def _path_value(path: _PathAttributes, line: str) -> None:
    """Record a labelled value line: received label, validity, communities."""
    if line.startswith("Received Label "):
        label = line.removeprefix("Received Label ")
        if label.lower() not in {"none", "-", "n/a"}:
            path["received_label"] = int(label) if label.isdecimal() else label
    elif line.startswith("Origin-AS validity: "):
        path["origin_as_validity"] = line.removeprefix("Origin-AS validity: ")
    elif line.startswith(_COMMUNITY_PREFIXES):
        _community(path, line)


def _community(path: _PathAttributes, line: str) -> None:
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
    target: _PathAttributes | _PrefixAttributes, line: str
) -> list[str] | None:
    if match := re.fullmatch(
        r"Advertised (?:(IPv[46] Unicast) paths )?to update-groups "
        r"\(with more than one peer\):",
        line,
    ):
        # Keep the released IPv4 update-group result unchanged.
        if match[1] == "IPv6 Unicast":
            target["advertised_address_family"] = match[1]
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


def _path_extensions(path: BgpPrefixPath, line: str) -> None:
    # This parser historically ignored unfamiliar path attributes.
    if m := re.fullmatch(rf"Connector: type: (\d+|{MISSING}), Value:\s*(\S+)", line):
        if "connector_type" in path or "connector_value" in path:
            return
        if m[1].isdecimal():
            path["connector_type"] = int(m[1])
        if not placeholder(m[2]):
            path["connector_value"] = m[2]
    elif m := re.fullmatch(r"Originator: (\S+), Cluster list: (.+)", line):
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
    r"show bgp vpnv4 unicast vrf "
    r"(?P<vrf>(?!(?:all|detail|summary|vrf|interface) )[^\s|]+) "
    rf"(?P<prefix>{IPV4_PREFIX})",
    doc_template="show bgp vpnv4 unicast vrf <vrf> <prefix>",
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
        if line == "Not advertised to any peer":
            result["not_advertised"] = True
        elif (match := _ENTRY_RE.match(line)) is not None:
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
                _path_extensions(path, line)

        if "prefix" not in result:
            msg = "No BGP routing table entry found in output"
            raise ValueError(msg)
        return result


class DetailSid(TypedDict):
    """SRv6 information for one SID."""

    sid_type: int
    sid_description: str
    behavior: NotRequired[int | str]
    sub_sub_tlv_count: NotRequired[int]
    f: NotRequired[str]
    r2: NotRequired[str]
    r3: NotRequired[str]
    locator_block_length: NotRequired[int]
    locator_node_length: NotRequired[int]
    function_length: NotRequired[int]
    argument_length: NotRequired[int]
    transpose_length: NotRequired[int]
    transpose_offset: NotRequired[int]
    structure_type: NotRequired[int]
    structure_description: NotRequired[str]


class DetailPath(_PathAttributes):
    """Path with comparison and SRv6 detail fields."""

    sids: NotRequired[dict[SegmentId, DetailSid]]
    flags: NotRequired[str]
    import_flags: NotRequired[str]
    if_handle: NotRequired[str]
    psid_r: NotRequired[str]
    best_of_as: NotRequired[str]
    comparison: NotRequired[str]
    compared_to_path: NotRequired[int]


class DetailResult(_PrefixAttributes):
    """Routing table entry with path comparisons or VRF prefix details."""

    flags: NotRequired[str]
    srv6_vpn_sid: NotRequired[str]
    paths: NotRequired[dict[BgpPathNumber, DetailPath]]


def _detail_origin(path: DetailPath, line: str, match: re.Match[str]) -> None:
    check_new(path, "origin", line)
    if not placeholder(match["origin"]):
        path["origin"] = match["origin"]
    for item in (part.strip() for part in match["rest"].split(",")):
        if fields(
            path,
            item,
            (
                r"metric (?P<n_metric>.+)",
                r"localpref (?P<n_localpref>.+)",
                r"weight (?P<n_weight>.+)",
            ),
        ):
            continue
        if item and not placeholder(item):
            path.setdefault("status", []).append(item)


def _detail_advertisement(target: DetailPath | DetailResult, line: str) -> list[str]:
    if m := re.fullmatch(
        r"Advertised (.+?) paths to update-groups \(with more than one peer\):", line
    ):
        check_new(target, "advertised_address_family", line)
        target["advertised_address_family"] = m[1]
        return target.setdefault("advertised_update_groups", [])
    items = _advertisement(target, line)
    if items is None:
        raise ValueError(line)
    return items


def _detail_header(result: DetailResult, line: str) -> None:
    if m := _ENTRY_RE.fullmatch(line):
        check_new(result, "prefix", line)
        result["prefix"] = m["prefix"]
        if m["rd"] and not placeholder(m["rd"]):
            result["rd"] = m["rd"]
    elif line == "Not advertised to any peer":
        check_new(result, "not_advertised", line)
        result["not_advertised"] = True
    elif re.fullmatch(r"Versions:|Process\s+bRIB/RIB\s+SendTblVer", line):
        return
    elif not fields(
        result,
        line,
        (
            r"Speaker\s+(?P<n_brib_version>\S+)\s+(?P<n_send_table_version>\S+)",
            r"Last Modified: (?P<last_modified>.+)",
            r"Paths: \((?P<n_paths_available>\S+) available"
            r"(?:, best #(?P<n_best_path>\S+))?\)",
            r"SRv6-VPN SID: (?P<srv6_vpn_sid>\S+)",
            r"Flags: (?P<flags>\S+);",
        ),
    ):
        raise ValueError(line)


def _detail_line(path: DetailPath, line: str) -> None:
    if fields(
        path,
        line,
        (
            r"Origin-AS validity: (?P<origin_as_validity>.+)",
            r"Flags: (?P<flags>\S+), import: (?P<import_flags>\S+)",
            r"best of AS (?P<best_of_as>\S+), (?P<comparison>.+)",
            r"(?P<comparison>.+) \(path #(?P<n_compared_to_path>\d+)\)",
            r"(?P<next_hop>[\da-fA-F.:]+)(?: \(metric (?P<n_next_hop_metric>\S+)\))?"
            r" from (?P<from_peer>[\da-fA-F.:]+) \((?P<router_id>[\d.]+)\)"
            r"(?:, if-handle (?P<if_handle>\S+))?",
            r"Received Path ID (?P<n_received_path_id>\S+), Local Path ID "
            r"(?P<n_local_path_id>\S+), "
            r"version (?P<n_version>\S+)",
            r"Source AFI: (?P<source_afi>.+?), Source VRF: (?P<source_vrf>\S+), "
            r"Source Route Distinguisher: (?P<source_rd>\S+)",
            r"PSID-Type:(?P<psid_type>\S+), SubTLV Count:(?P<n_sub_tlv_count>[^,]+)"
            r"(?:, R:(?P<psid_r>\S+),)?",
        ),
    ):
        return
    if match := _ORIGIN_RE.match(line):
        _detail_origin(path, line, match)
    elif line.startswith("Received Label "):
        check_new(path, "received_label", line)
        if not placeholder(line.removeprefix("Received Label ")):
            _path_value(path, line)
    elif line.startswith(_COMMUNITY_PREFIXES):
        _community(path, line)
    elif line == "Not advertised to any peer":
        check_new(path, "not_advertised", line)
        path["not_advertised"] = True
    elif "next_hop" not in path and (m := _AS_PATH_RE.fullmatch(line)):
        path["as_path"] = (path.get("as_path", "") + " " + m["as_path"]).strip()
        if m["rr"]:
            path["received_from_rr_client"] = True
    else:
        _detail_srv6(path, line)


def _sid_info(path: DetailPath, m: re.Match[str]) -> None:
    sids = path.setdefault("sids", {})
    check_new(sids, m["sid"], m[0])
    behavior = m["behavior"]
    sid = DetailSid(
        sid_type=int(m[1]),
        sid_description=m[2],
    )
    if not placeholder(behavior):
        sid["behavior"] = int(behavior) if behavior.isdecimal() else behavior
    if m["count"].isdigit():
        sid["sub_sub_tlv_count"] = int(m["count"])
    if m["f"] and not placeholder(m["f"]):
        sid["f"] = m["f"]
    if m["r2"] and not placeholder(m["r2"]):
        sid["r2"] = m["r2"]
    if m["r3"] and not placeholder(m["r3"]):
        sid["r3"] = m["r3"]
    sids[m["sid"]] = sid


def _structure(path: DetailPath, line: str) -> None:
    if not (sids := path.get("sids")):
        raise ValueError(line)
    sid = sids[next(reversed(sids))]
    if not fields(
        sid,
        line,
        (
            r"T:(?P<n_structure_type>\S+)\((?P<structure_description>[^)]+)\):",
            r"Length \[Loc-blk,Loc-node,Func,Arg\]:\[(?P<n_locator_block_length>[^,]+),"
            r"(?P<n_locator_node_length>[^,]+),(?P<n_function_length>[^,]+),"
            r"(?P<n_argument_length>[^\]]+)\], "
            r"Tpose-len:(?P<n_transpose_length>\S+), "
            r"Tpose-offset:(?P<n_transpose_offset>\S+)",
        ),
    ):
        raise ValueError(line)


def _detail_srv6(path: DetailPath, line: str) -> None:
    if line in {"SubTLV:", "SubSubTLV:"}:
        return
    if m := re.fullmatch(r"Originator: (\S+), Cluster list: (.+)", line):
        check_new(path, "originator", line)
        path.update(originator=m[1], cluster_list=m[2].split(", "))
    elif m := re.fullmatch(
        r"T:(\d+)\(([^)]+)\), Sid:(?P<sid>\S+), "
        r"(?:F:(?P<f>\S+), R2:(?P<r2>\S+), )?Behavior:(?P<behavior>[^,]+), "
        rf"(?:R3:(?P<r3>\S+), )?SS-TLV Count:(?P<count>\d+|{MISSING})",
        line,
    ):
        _sid_info(path, m)
    else:
        _structure(path, line)


_AF_PREFIX = (
    r"(?P<address_family>(?:ipv|vpnv)[46](?: [\w-]+)?) "
    r"(?P<prefix>[\da-fA-F.:]+(?:/\d+)?)"
)


@register(
    OS.CISCO_IOSXR,
    r"show bgp (?P<address_family>ipv[46]) unicast (?P<prefix>[\da-f.:]+/\d+) detail",
    doc_template="show bgp <address-family> unicast <prefix> detail",
)
@register(
    OS.CISCO_IOSXR,
    r"show bgp l2vpn evpn rd (?P<rd>[\d.]+:\d+) "
    r"(?P<prefix>(?:\[[^\s|\]]+\])+/\d+) detail",
    doc_template="show bgp l2vpn evpn rd <rd> <prefix> detail",
)
@register(
    OS.CISCO_IOSXR,
    r"show bgp vrf (?P<vrf>[^\s|]+) " + _AF_PREFIX + r" detail",
    doc_template="show bgp vrf <vrf> <address-family> <prefix> detail",
)
@register(
    OS.CISCO_IOSXR,
    r"show bgp " + _AF_PREFIX + r" bestpath-compare",
    doc_template="show bgp <address-family> <prefix> bestpath-compare",
)
class ShowBgpPrefixDetailParser(BaseParser[DetailResult, "DetailResultWithNulls"]):
    """Read the additional fields in detail and bestpath comparison output."""

    tags = ShowBgpVrfIpv4UnicastPrefixParser.tags

    @classmethod
    def parse(cls, output: str) -> DetailResult:
        """Read complete rows, including wrapped advertisements and attributes."""
        result: DetailResult = {}
        path: DetailPath | None = None
        items: list[str] | None = None
        indent = 0
        lines = Lines("\n".join(_entry_lines(output)))
        _detail_header(result, lines.require(_ENTRY_RE.pattern)[0])
        while lines.line:
            raw = " " * lines.indent + lines.line
            line = lines.require(".+")[0]
            if items is not None and _advertised_item(raw, indent):
                items.extend(line.split())
                continue
            items = None
            if line.startswith("Advertised "):
                items = _detail_advertisement(
                    path if path is not None else result, line
                )
                indent = len(raw) - len(raw.lstrip())
            elif m := re.fullmatch(
                rf"Path #(\d+):(?: Received by speaker (\d+|{MISSING}))?", line
            ):
                paths = result.setdefault("paths", {})
                check_new(paths, m[1], line)
                path = paths[m[1]] = DetailPath()
                if m[2] and m[2].isdigit():
                    path["speaker"] = int(m[2])
            elif path is None:
                _detail_header(result, line)
            else:
                _detail_line(path, line)
        return result
