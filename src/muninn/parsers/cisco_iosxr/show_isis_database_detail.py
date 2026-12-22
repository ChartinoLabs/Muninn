"""Parser for 'show isis database detail' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_isis_database_detail import (
        ShowIsisDatabaseDetailResultWithNulls,
    )

MetricTopology = Annotated[
    str, SchemaDoc("IS-IS topology name or `Standard` when no topology is shown.")
]
LspOrigin = Annotated[
    str, SchemaDoc("IS-IS system ID or hostname followed by the pseudonode ID.")
]
InstanceKey = Annotated[
    str,
    SchemaDoc("IS-IS instance name or number, or `default` when no heading is shown."),
]
DatabaseLevel = Annotated[
    str, SchemaDoc("IS-IS level label or `Level-2` when no database heading is shown.")
]
LspId = Annotated[str, SchemaDoc("IS-IS link state packet ID.")]
LevelLabel = Annotated[
    str, SchemaDoc("IS-IS level label, either `Level-1` or `Level-2`.")
]


class IsisIsNeighborEntry(TypedDict):
    """Schema for an IS-IS neighbor. Parallel links give one metric each."""

    metrics: list[int]


class IsisReachabilityEntry(TypedDict):
    """Schema for a reachable IPv4 or IPv6 prefix."""

    metric: int


class IsisLspHeader(TypedDict):
    """Fields carried by both summary and detailed database rows."""

    sequence_number: str
    checksum: str
    holdtime: int
    holdtime_received: NotRequired[int]
    att: int
    p_bit: int
    ol: int
    is_local: NotRequired[bool]


class IsisLspEntry(IsisLspHeader):
    """Schema for a single IS-IS LSP entry.

    Neighbors and prefixes are keyed by topology (``Standard`` when the device
    names none), then by neighbor ID or prefix.
    """

    area_address: NotRequired[str]
    nlpid: NotRequired[list[str]]
    router_id: NotRequired[str]
    ip_address: NotRequired[str]
    ipv6_address: NotRequired[str]
    hostname: NotRequired[str]
    lsp_mtu: NotRequired[int]
    mt: NotRequired[list[str]]
    is_neighbors: NotRequired[
        dict[MetricTopology, dict[LspOrigin, IsisIsNeighborEntry]]
    ]
    ip_reachability: NotRequired[
        dict[MetricTopology, dict[Prefix, IsisReachabilityEntry]]
    ]
    ipv6_reachability: NotRequired[
        dict[MetricTopology, dict[Prefix, IsisReachabilityEntry]]
    ]


class ShowIsisDatabaseDetailResult(TypedDict):
    """Schema for 'show isis database detail' parsed output.

    Top-level keys are IS-IS instances, each containing level information
    and LSP entries keyed by LSPID. LSP counts are keyed by instance and level.
    """

    instances: dict[InstanceKey, dict[DatabaseLevel, dict[LspId, IsisLspEntry]]]
    total_lsp_count: NotRequired[dict[InstanceKey, dict[LevelLabel, int]]]
    local_lsp_count: NotRequired[dict[InstanceKey, dict[LevelLabel, int]]]


# Database header: "IS-IS <instance> (Level-X) Link State Database"
_DB_HEADER_PATTERN = re.compile(
    r"^IS-IS\s+(?P<instance>\S+)\s+\((?P<level>Level-\d+)\)\s+"
    r"Link\s+State\s+Database\s*$"
)

# LSP entry line:
# LSPID                 LSP Seq Num  LSP Checksum  LSP Holdtime/Rcvd  ATT/P/OL
# RouterA.00-00    *    0x00009ee4   0x159d        849  /*            0/0/0
_LSP_PATTERN = re.compile(
    r"^(?P<lsp_id>\S+\.[0-9a-fA-F]+-[0-9a-fA-F]+)\s+"
    r"(?P<local>\*)?\s*"
    r"(?P<seq>0x[0-9a-fA-F]+)\s+"
    r"(?P<checksum>0x[0-9a-fA-F]+)\s+"
    r"(?P<holdtime>\d+)\s+"
    r"(?:/(?P<rcvd>\d+|\*))?\s+"
    r"(?P<att>\d)/(?P<p>\d)/(?P<ol>\d)\s*$"
)

# Total count line: "Total Level-2 LSP count: 13     Local Level-2 LSP count: 3"
_TOTAL_PATTERN = re.compile(
    r"^\s*Total\s+(?P<level>Level-\d+)\s+LSP\s+count:\s+(?P<count>\d+)"
    r"(?:\s+Local\s+(?:Level-\d+)\s+LSP\s+count:\s+(?P<local_count>\d+))?"
)

# TLV patterns - scalar fields
_AREA_ADDRESS = re.compile(r"^\s+Area Address:\s+(?P<area>\S+)\s*$")
_LSP_MTU = re.compile(r"^\s+LSP MTU:\s+(?P<mtu>\d+)\s*$")
_NLPID = re.compile(r"^\s+NLPID:\s+(?P<nlpid>\S+)\s*$")
_ROUTER_ID = re.compile(r"^\s+Router ID:\s+(?P<id>\S+)\s*$")
_IP_ADDRESS = re.compile(r"^\s+IP Address:\s+(?P<ip>\S+)\s*$")
_IPV6_ADDRESS = re.compile(r"^\s+IPv6 Address:\s+(?P<ip>\S+)\s*$")
_HOSTNAME = re.compile(r"^\s+Hostname:\s+(?P<hostname>\S+)\s*$")
_MT = re.compile(r"^\s+MT:\s+(?P<mt>.+?)(?:\s+\d/\d/\d)?\s*$")

# Metric-based TLV lines:
#   "  Metric: 10         IS-Extended RouterB.00"
#   "  Metric: 0          MT (IPv6 Unicast) IPv6 2001:db8::1/128"
_METRIC = re.compile(
    r"^\s+Metric:\s+(?P<metric>\d+)\s+"
    r"(?:MT\s+\((?P<topology>[^)]+)\)\s+)?"
    r"(?P<kind>IS-Extended|IP-Extended|IPv6)\s+(?P<target>\S+)\s*$"
)


def _build_lsp_entry(lsp_match: re.Match[str]) -> tuple[str, IsisLspEntry]:
    """Construct an LSP entry from a regex match. Returns (lsp_id, entry)."""
    holdtime_rcvd_raw = lsp_match.group("rcvd")
    lsp: IsisLspEntry = {
        "sequence_number": lsp_match.group("seq"),
        "checksum": lsp_match.group("checksum"),
        "holdtime": int(lsp_match.group("holdtime")),
        "att": int(lsp_match.group("att")),
        "p_bit": int(lsp_match.group("p")),
        "ol": int(lsp_match.group("ol")),
    }
    if holdtime_rcvd_raw and holdtime_rcvd_raw != "*":
        lsp["holdtime_received"] = int(holdtime_rcvd_raw)
    if lsp_match.group("local"):
        lsp["is_local"] = True
    return lsp_match.group("lsp_id"), lsp


def _parse_identity_tlv(line: str, lsp: IsisLspEntry) -> bool:
    """Try to parse identity-related TLV fields. Returns True if matched."""
    area_match = _AREA_ADDRESS.match(line)
    if area_match:
        lsp["area_address"] = area_match.group("area")
        return True

    rid_match = _ROUTER_ID.match(line)
    if rid_match:
        lsp["router_id"] = rid_match.group("id")
        return True

    ip_match = _IP_ADDRESS.match(line)
    if ip_match:
        lsp["ip_address"] = ip_match.group("ip")
        return True

    ipv6_match = _IPV6_ADDRESS.match(line)
    if ipv6_match:
        lsp["ipv6_address"] = ipv6_match.group("ip")
        return True

    hostname_match = _HOSTNAME.match(line)
    if hostname_match:
        lsp["hostname"] = hostname_match.group("hostname")
        return True

    return False


def _parse_capability_tlv(line: str, lsp: IsisLspEntry) -> bool:
    """Try to parse capability TLV fields (MTU, NLPID, MT). Returns True if matched."""
    mtu_match = _LSP_MTU.match(line)
    if mtu_match:
        lsp["lsp_mtu"] = int(mtu_match.group("mtu"))
        return True

    nlpid_match = _NLPID.match(line)
    if nlpid_match:
        if "nlpid" not in lsp:
            lsp["nlpid"] = []
        lsp["nlpid"].append(nlpid_match.group("nlpid"))
        return True

    mt_match = _MT.match(line)
    if mt_match:
        if "mt" not in lsp:
            lsp["mt"] = []
        lsp["mt"].append(mt_match.group("mt").strip())
        return True

    return False


def _parse_metric_tlv(line: str, lsp: IsisLspEntry) -> bool:
    """Try to parse metric-based TLV fields. Returns True if matched."""
    match = _METRIC.match(line)
    if not match:
        return False

    metric = int(match.group("metric"))
    topology = match.group("topology") or "Standard"
    target = match.group("target")
    if match.group("kind") == "IS-Extended":
        neighbors = lsp.setdefault("is_neighbors", {}).setdefault(topology, {})
        neighbors.setdefault(target, {"metrics": []})["metrics"].append(metric)
    elif match.group("kind") == "IP-Extended":
        prefixes = lsp.setdefault("ip_reachability", {}).setdefault(topology, {})
        prefixes[target] = {"metric": metric}
    else:
        prefixes = lsp.setdefault("ipv6_reachability", {}).setdefault(topology, {})
        prefixes[target] = {"metric": metric}
    return True


def _record_lsp_counts(
    match: re.Match[str],
    instance: str,
    total_counts: dict[str, dict[str, int]],
    local_counts: dict[str, dict[str, int]],
) -> None:
    """Record total and local LSP counts from a footer match."""
    level = match.group("level")
    total_counts.setdefault(instance, {})[level] = int(match.group("count"))
    local_raw = match.group("local_count")
    if local_raw:
        local_counts.setdefault(instance, {})[level] = int(local_raw)


@register(OS.CISCO_IOSXR, "show isis database detail")
class ShowIsisDatabaseDetailParser(
    BaseParser["ShowIsisDatabaseDetailResult", "ShowIsisDatabaseDetailResultWithNulls"]
):
    """Parser for 'show isis database detail' command on IOS-XR.

    Parses the IS-IS link state database detail output including LSP headers
    and TLV contents (area address, NLPID, router ID, hostname, IS neighbors,
    IP reachability, and IPv6 reachability).
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.ISIS,
            ParserTag.ROUTING,
        }
    )

    @classmethod
    def parse(cls, output: str) -> "ShowIsisDatabaseDetailResult":
        """Parse 'show isis database detail' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed LSP data grouped by IS-IS instance and level.

        Raises:
            ValueError: If no LSP entries found in output.
        """
        instances: dict[str, dict[str, dict[str, IsisLspEntry]]] = {}
        total_lsp_count: dict[str, dict[str, int]] = {}
        local_lsp_count: dict[str, dict[str, int]] = {}
        current_instance: str | None = None
        current_level: str | None = None
        current_lsp: IsisLspEntry | None = None

        for line in output.splitlines():
            if not line.strip():
                continue

            db_match = _DB_HEADER_PATTERN.match(line.strip())
            if db_match:
                current_instance = db_match.group("instance")
                current_level = db_match.group("level")
                instances.setdefault(current_instance, {}).setdefault(current_level, {})
                current_lsp = None
                continue

            lsp_match = _LSP_PATTERN.match(line)
            if lsp_match:
                current_instance, current_level = cls._ensure_context(
                    current_instance, current_level, instances
                )
                lsp_id, current_lsp = _build_lsp_entry(lsp_match)
                if lsp_id in instances[current_instance][current_level]:
                    msg = f"Duplicate LSP ID {lsp_id}"
                    raise ValueError(msg)
                instances[current_instance][current_level][lsp_id] = current_lsp
                continue

            total_match = _TOTAL_PATTERN.match(line)
            if total_match:
                _record_lsp_counts(
                    total_match,
                    current_instance or "default",
                    total_lsp_count,
                    local_lsp_count,
                )
                continue

            if current_lsp is not None:
                (
                    _parse_identity_tlv(line, current_lsp)
                    or _parse_capability_tlv(line, current_lsp)
                    or _parse_metric_tlv(line, current_lsp)
                )

        if not instances:
            msg = "No IS-IS LSP entries found in output"
            raise ValueError(msg)

        return cls._build_result(instances, total_lsp_count, local_lsp_count)

    @staticmethod
    def _build_result(
        instances: dict[str, dict[str, dict[str, IsisLspEntry]]],
        total_lsp_count: dict[str, dict[str, int]],
        local_lsp_count: dict[str, dict[str, int]],
    ) -> "ShowIsisDatabaseDetailResult":
        """Assemble the final result dict from parsed components."""
        result: ShowIsisDatabaseDetailResult = {"instances": instances}
        if total_lsp_count:
            result["total_lsp_count"] = total_lsp_count
        if local_lsp_count:
            result["local_lsp_count"] = local_lsp_count
        return result

    @staticmethod
    def _ensure_context(
        current_instance: str | None,
        current_level: str | None,
        instances: dict[str, dict[str, dict[str, IsisLspEntry]]],
    ) -> tuple[str, str]:
        """Ensure instance/level context exists, defaulting if needed."""
        if current_instance is None or current_level is None:
            current_instance = "default"
            current_level = "Level-2"
            instances.setdefault(current_instance, {}).setdefault(current_level, {})
        return current_instance, current_level
