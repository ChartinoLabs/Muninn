"""Parser for 'show bgp vrf <vrf> ipv4 unicast <prefix>' on Cisco IOS-XR."""

import re
from typing import ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag


class BgpPrefixPath(TypedDict):
    """Schema for one path to the prefix."""

    speaker: NotRequired[int]
    as_path: NotRequired[str]
    received_from_rr_client: NotRequired[bool]
    not_advertised: NotRequired[bool]
    next_hop: NotRequired[str]
    next_hop_metric: NotRequired[int]
    from_peer: NotRequired[str]
    router_id: NotRequired[str]
    received_label: NotRequired[int]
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

    not_in_table: NotRequired[bool]
    prefix: NotRequired[str]
    rd: NotRequired[str]
    brib_version: NotRequired[int]
    send_table_version: NotRequired[int]
    local_label: NotRequired[int]
    last_modified: NotRequired[str]
    paths_available: NotRequired[int]
    best_path: NotRequired[int]
    paths: NotRequired[dict[str, BgpPrefixPath]]


_ENTRY_RE = re.compile(
    r"^BGP routing table entry for (?P<prefix>\S+?)"
    r"(?:, Route Distinguisher: (?P<rd>\S+))?$"
)
_SPEAKER_RE = re.compile(r"^Speaker\s+(?P<brib>\d+)\s+(?P<send>\d+)$")
_LOCAL_LABEL_RE = re.compile(r"^Local Label: (?P<label>\d+)$")
_LAST_MODIFIED_RE = re.compile(r"^Last Modified: (?P<when>.+)$")
_PATHS_RE = re.compile(
    r"^Paths: \((?P<available>\d+) available(?:, best #(?P<best>\d+))?"
)
_PATH_RE = re.compile(r"^Path #(?P<number>\d+): Received by speaker (?P<speaker>\d+)$")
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
# Update groups ("0.2") and peer addresses: every item has a dot or a colon,
# unlike an AS path.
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


def _path_line(path: BgpPrefixPath, line: str) -> None:
    """Record one line of a path's detail."""
    if line == "Not advertised to any peer":
        path["not_advertised"] = True
    elif (match := _NEXT_HOP_RE.match(line)) and "next_hop" not in path:
        path["next_hop"] = match["next_hop"]
        if match["metric"] is not None:
            path["next_hop_metric"] = int(match["metric"])
        path["from_peer"] = match["peer"]
        path["router_id"] = match["router_id"]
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
    elif (
        "as_path" not in path
        and "next_hop" not in path
        and (match := _AS_PATH_RE.match(line)) is not None
    ):
        path["as_path"] = match["as_path"]
        if match["rr"]:
            path["received_from_rr_client"] = True
    else:
        _path_value(path, line)


def _path_value(path: BgpPrefixPath, line: str) -> None:
    """Record a labelled value line: received label, validity, communities."""
    if line.startswith("Received Label "):
        path["received_label"] = int(line.removeprefix("Received Label "))
    elif line.startswith("Origin-AS validity: "):
        path["origin_as_validity"] = line.removeprefix("Origin-AS validity: ")
    elif line.startswith(_COMMUNITY_PREFIXES):
        _community(path, line)


def _community(path: BgpPrefixPath, line: str) -> None:
    """Record a community, extended community or large community line."""
    kind, _, value = line.partition(": ")
    if kind == "Community":
        path["community"] = value.strip()
    elif kind == "Extended community":
        path["extended_community"] = value.strip()
    else:
        path["large_community"] = value.strip()


@register(
    OS.CISCO_IOSXR,
    r"show bgp vrf (?P<vrf>\S+) ipv4 unicast (?P<prefix>\d+\.\d+\.\d+\.\d+(?:/\d+)?)",
)
@register(
    OS.CISCO_IOSXR,
    r"show ip bgp vrf (?P<vrf>\S+) (?P<prefix>\d+\.\d+\.\d+\.\d+(?:/\d+)?)",
)
class ShowBgpVrfIpv4UnicastPrefixParser(BaseParser[ShowBgpVrfIpv4UnicastPrefixResult]):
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
            result["local_label"] = int(match["label"])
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
        in_advertised_list = False
        for line in map(str.strip, output.splitlines()):
            if not line:
                continue
            if "Network not in table" in line:
                return {"not_in_table": True}
            # "Advertised to ..." headers are followed by update-group or peer lines.
            if line.startswith("Advertised to"):
                in_advertised_list = True
                continue
            if in_advertised_list and _ADVERTISED_ITEM_RE.match(line):
                continue
            in_advertised_list = False
            if (match := _PATH_RE.match(line)) is not None:
                path = {"speaker": int(match["speaker"])}
                result.setdefault("paths", {})[match["number"]] = path
            elif path is None:
                cls._header_line(result, line)
            else:
                _path_line(path, line)

        if "prefix" not in result:
            msg = "No BGP routing table entry found in output"
            raise ValueError(msg)
        return result
