"""Parser for 'show bgp all detail' / 'show ip bgp all detail' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, Any, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._bgp import present
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import AddressFamily, Prefix, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_bgp_all_detail import ShowBgpAllDetailResultWithNulls

DetailedRoute = Annotated[
    str,
    SchemaDoc("IP prefix, optionally preceded by a bracketed RD, or an EVPN route."),
]
RouteDistinguisher = Annotated[str, SchemaDoc("BGP route distinguisher.")]


class PathEntry(TypedDict):
    """Schema for a single BGP path within a route."""

    as_path: NotRequired[str]
    origin: NotRequired[str]
    next_hop: str
    link_local_next_hop: NotRequired[str]
    from_peer: str
    router_id: str
    metric: NotRequired[int]
    localpref: NotRequired[int]
    weight: NotRequired[int]
    valid: NotRequired[bool]
    best: NotRequired[bool]
    internal: NotRequired[bool]
    sourced: NotRequired[bool]
    multipath: NotRequired[bool]
    refresh_epoch: NotRequired[int]
    rx_pathid: NotRequired[str]
    tx_pathid: NotRequired[str]
    community: NotRequired[str]
    extended_community: NotRequired[str]
    originator: NotRequired[str]
    cluster_list: NotRequired[str]
    mpls_labels_in: NotRequired[str]
    mpls_labels_out: NotRequired[str]
    evpn_esi: NotRequired[str]
    gateway_address: NotRequired[str]
    local_vtep: NotRequired[str]
    external: NotRequired[bool]
    received_only: NotRequired[bool]
    via: NotRequired[str]
    inaccessible: NotRequired[bool]
    aggregator_as: NotRequired[str]
    aggregator_id: NotRequired[str]
    atomic_aggregate: NotRequired[bool]
    imported_from_rd: NotRequired[str]
    imported_from_prefix: NotRequired[str]
    imported_from_scope: NotRequired[str]
    next_hop_metric: NotRequired[int]
    evpn_label: NotRequired[int]
    updated: NotRequired[str]
    origin_flags: NotRequired[list[str]]


class RouteEntry(TypedDict):
    """Schema for a single BGP route (prefix)."""

    version: int
    paths_available: NotRequired[int]
    best_path: NotRequired[int]
    table: NotRequired[str]
    paths: NotRequired[list[PathEntry]]
    no_best_path: NotRequired[bool]
    no_table: NotRequired[bool]
    not_advertised_to_any_peer: NotRequired[bool]
    advertised_to_update_groups: NotRequired[list[int]]
    flag: NotRequired[str]
    rib_failure: NotRequired[str]
    multipath: NotRequired[str]
    bestpath: NotRequired[str]


class RouteDistinguisherEntry(TypedDict):
    """Schema for a Route Distinguisher group."""

    default_vrf: NotRequired[str]
    rd: NotRequired[str]
    routes: dict[DetailedRoute, RouteEntry]


class AddressFamilyEntry(TypedDict):
    """Schema for routes within an address family."""

    routes: NotRequired[dict[Prefix, RouteEntry]]
    route_distinguishers: NotRequired[dict[RouteDistinguisher, RouteDistinguisherEntry]]


class ShowBgpAllDetailResult(TypedDict):
    """Schema for 'show bgp all detail' parsed output."""

    address_families: dict[AddressFamily, AddressFamilyEntry]


# --- Compiled regex patterns ---

_AF_HEADER_RE = re.compile(r"^\s*For address family:\s+(.+?)\s*$")

_RD_RE = re.compile(
    r"^\s*Route Distinguisher:\s+(\S+)"
    r"(?:\s+\(default for vrf (\S+)\))?\s*$"
)

_ROUTE_ENTRY_RE = re.compile(
    r"^\s*BGP routing table entry for\s+"
    r"(?:\[[\d:]+\])?"  # optional EVPN RD prefix like [5][65535:1][0][24][...]
    r"(?:\d+:\d+:)?"  # optional VPN RD prefix like 100:100:
    r"(\S+),\s+version\s+(\d+)"
)

_ROUTE_FULL_PREFIX_RE = re.compile(
    r"^\s*BGP routing table entry for\s+(\S+),\s+version\s+(\d+)"
)

_PATHS_RE = re.compile(
    r"^\s*Paths:\s+\((\d+)\s+available,\s+best\s+#(\d+),\s+(?:table\s+([^,)\s]+)|no\s+table)"
    r"(?:,\s*(.+?)\s*)?\)\s*$"
)

_PATHS_NO_BEST_RE = re.compile(
    r"^\s*Paths:\s+\((\d+)\s+available,\s+no\s+best\s+path\)\s*$"
)

_FLAG_RE = re.compile(r"^\s*Flag:\s+(\S+)\s*$")

_BESTPATH_RE = re.compile(r"^\s*BGP Bestpath:\s+(.+?)\s*$")

_MULTIPATH_RE = re.compile(r"^\s*Multipath:\s+(.+?)\s*$")

_REFRESH_EPOCH_RE = re.compile(r"^\s*Refresh Epoch\s+(\d+)")

_ORIGIN_LINE_RE = re.compile(
    r"^\s*Origin\s+(?P<origin>\S+)"
    r"(?:,\s*metric\s+(?P<metric>\d+))?"
    r"(?:,\s*localpref\s+(?P<localpref>\d+))?"
    r"(?:,\s*weight\s+(?P<weight>\d+))?"
    r",\s*(?P<flags>.+)$"
)

_NEXT_HOP_RE = re.compile(
    r"^\s*(?P<nexthop>\S+)"
    r"(?:\s+\((?P<link_local>[0-9A-Fa-f]*:[0-9A-Fa-f:]+)\))?"
    r"(?:\s+\(metric\s+(?P<nh_metric>\d+)\s*\))?"  # optional (metric N)
    r"(?:\s+\((?:(?P<inaccessible>inaccessible)|via\s+(?P<via>(?:vrf\s+)?\S+))\)){0,2}"
    r"\s+from\s+(?P<from>\S+)"
    r"\s+\((?P<rid>[^)]+)\)"
)

_RX_TX_RE = re.compile(r"^\s*rx pathid:\s+(\S+),\s+tx pathid:\s+(\S+)")

_COMMUNITY_RE = re.compile(r"^\s*Community:\s+(.+?)\s*$")
_EXT_COMMUNITY_RE = re.compile(r"^\s*Extended Community:\s+(.+?)\s*$")
_ORIGINATOR_RE = re.compile(r"^\s*Originator:\s+(\S+),\s+Cluster list:\s+(.+?)\s*$")
_MPLS_RE = re.compile(r"^\s*mpls labels in/out\s+(.+)/(\S+)\s*$")
_UPDATED_RE = re.compile(r"^\s*Updated on\s+(.+?)\s*$")

_EVPN_ESI_RE = re.compile(
    r"^\s*EVPN ESI:\s+(\S+),\s+Gateway Address:\s+(\S+)"
    r",\s+local vtep:\s+(\S+),\s+Label\s+(\d+)"
)


def _is_noise_line(stripped: str) -> bool:
    """Return True if a line is a device prompt or noise."""
    if not stripped:
        return True
    if "#" in stripped and ("show " in stripped.lower() or stripped.endswith("#")):
        return True
    return stripped.startswith("Load for ") or stripped.startswith("Time source ")


def _extract_as_path(line: str) -> tuple[str, bool]:
    """Extract AS path and received-only flag after Refresh Epoch.

    Returns:
        Tuple of (as_path, received_only).
    """
    stripped = line.strip()
    received_only = "(received-only)" in stripped
    if stripped.startswith("Local"):
        return "Local", received_only
    return stripped.split(",")[0].strip(), received_only


def _apply_path_source(line: str, path: PathEntry) -> None:
    """Read source metadata following the AS path."""
    as_path, received_only = _extract_as_path(line)
    if as_path:
        path["as_path"] = as_path
    if received_only:
        path["received_only"] = True
    aggregate = re.search(r"\(aggregated by (\d+(?:\.\d+)?) (\S+?)\)", line)
    if aggregate:
        path["aggregator_as"] = aggregate[1]
        path["aggregator_id"] = aggregate[2]
    line = re.sub(r"imported path from \[([\d.:]+)\]", r"imported path from \1:", line)
    imported = re.search(
        r"imported path from (?:(\d+(?:\.\d+)*:\d+):)?(\S+)(?: \(([^)]+)\))?", line
    )
    if imported:
        if imported[1]:
            path["imported_from_rd"] = imported[1]
        path["imported_from_prefix"] = imported[2]
        if imported[3]:
            path["imported_from_scope"] = imported[3]


def _path_from_hop(nh_match: re.Match[str], source: str) -> PathEntry:
    """Read the AS path, source, and next-hop attributes."""
    path: PathEntry = {
        "next_hop": nh_match.group("nexthop"),
        "from_peer": nh_match.group("from"),
        "router_id": nh_match.group("rid"),
    }
    _apply_path_source(source, path)
    if nh_match["link_local"]:
        path["link_local_next_hop"] = nh_match["link_local"]
    if nh_match["inaccessible"]:
        path["inaccessible"] = True
    nh_metric = nh_match.group("nh_metric")
    if nh_metric:
        path["next_hop_metric"] = int(nh_metric)
    via = nh_match.group("via")
    if present(via):
        path["via"] = via
    return path


def _parse_path_attributes(lines: list[str], idx: int) -> tuple[PathEntry | None, int]:
    """Parse a single BGP path starting from the AS path / source line.

    Returns the parsed PathEntry and the next line index.
    """
    if idx + 1 >= len(lines):
        return None, len(lines)

    source = lines[idx]
    idx += 1

    # Next line should be the next-hop line
    nh_match = _NEXT_HOP_RE.match(lines[idx])
    if not nh_match:
        return None, idx

    path = _path_from_hop(nh_match, source)
    idx += 1

    # Parse attribute lines until a boundary
    while idx < len(lines):
        stripped = lines[idx].strip()
        if not stripped:
            idx += 1
            continue
        if _is_path_boundary(stripped):
            break
        _parse_single_attribute(stripped, path)
        idx += 1

    return path, idx


def _is_path_boundary(stripped: str) -> bool:
    """Return True if the stripped line starts a new section or path."""
    if stripped.startswith("BGP routing table entry"):
        return True
    if stripped.startswith("For address family:"):
        return True
    if stripped.startswith("Route Distinguisher:"):
        return True
    if _REFRESH_EPOCH_RE.match(stripped):
        return True
    return False


_ORIGIN_INT_FIELDS: tuple[tuple[str, str], ...] = (
    ("metric", "metric"),
    ("localpref", "localpref"),
    ("weight", "weight"),
)

_ORIGIN_BOOL_FLAGS: tuple[tuple[str, str], ...] = (
    ("atomic-aggregate", "atomic_aggregate"),
    ("internal", "internal"),
    ("external", "external"),
    ("sourced", "sourced"),
)


def _apply_origin_match(m: re.Match[str], path: PathEntry) -> None:
    """Apply Origin line match groups to a path entry."""
    _d = cast(dict[str, Any], path)
    path["origin"] = m.group("origin")
    for group_name, field_name in _ORIGIN_INT_FIELDS:
        val = m.group(group_name)
        if val:
            _d[field_name] = int(val)
    flag_set = {f.strip() for f in m.group("flags").split(",")}
    if "valid" in flag_set:
        path["valid"] = True
    elif "invalid" in flag_set or "not valid" in flag_set:
        path["valid"] = False
    if "best" in flag_set:
        path["best"] = True
    elif "not best" in flag_set:
        path["best"] = False
    for flag, field in _ORIGIN_BOOL_FLAGS:
        if flag in flag_set:
            _d[field] = True
    if any("multipath" in f for f in flag_set):
        path["multipath"] = True


def _apply_evpn_match(m: re.Match[str], path: PathEntry) -> None:
    """Apply EVPN ESI match groups to a path entry."""
    path["evpn_esi"] = m.group(1)
    path["gateway_address"] = m.group(2)
    path["local_vtep"] = m.group(3)
    path["evpn_label"] = int(m.group(4))


def _parse_single_attribute(stripped: str, path: PathEntry) -> bool:
    """Apply a common path attribute and indicate whether it matched."""
    m = _ORIGIN_LINE_RE.match(stripped)
    if m:
        _apply_origin_match(m, path)
        return True

    m = _RX_TX_RE.match(stripped)
    if m:
        path["rx_pathid"] = m.group(1)
        path["tx_pathid"] = m.group(2)
        return True

    m = _COMMUNITY_RE.match(stripped)
    if m:
        path["community"] = m.group(1)
        return True

    m = _EXT_COMMUNITY_RE.match(stripped)
    if m:
        path["extended_community"] = m.group(1)
        return True

    m = _ORIGINATOR_RE.match(stripped)
    if m:
        path["originator"] = m.group(1)
        path["cluster_list"] = m.group(2)
        return True

    m = _MPLS_RE.match(stripped)
    if m:
        path["mpls_labels_in"] = m.group(1)
        path["mpls_labels_out"] = m.group(2)
        return True

    m = _EVPN_ESI_RE.match(stripped)
    if m:
        _apply_evpn_match(m, path)
        return True

    m = _UPDATED_RE.match(stripped)
    if m:
        path["updated"] = m.group(1)
        return True

    return False


def _parse_route_header(
    lines: list[str], idx: int
) -> tuple[
    str,
    int,
    str | None,
    int | None,
    int | None,
    str | None,
    str | None,
    str | None,
    bool,
    str | None,
    int,
]:
    """Parse the header portion of a route block.

    Returns (raw_prefix, version, bestpath, paths_available, best_path,
             table, rib_failure, multipath, no_best_path, flag, next_idx).
    """
    m = _ROUTE_FULL_PREFIX_RE.match(lines[idx])
    if not m:
        msg = f"Expected route entry at line {idx}"
        raise ValueError(msg)

    raw_prefix = m.group(1)
    version = int(m.group(2))
    idx += 1

    # Optional: BGP Bestpath line
    bestpath = None
    if idx < len(lines) and (bp := _BESTPATH_RE.match(lines[idx])):
        bestpath = bp.group(1)
        idx += 1

    # Paths line
    (paths_available, best_path, table, rib_failure, no_best_path, idx) = (
        _parse_paths_line(lines, idx)
    )

    # Optional: Flag line
    flag = None
    if idx < len(lines) and (fm := _FLAG_RE.match(lines[idx])):
        flag = fm.group(1)
        idx += 1

    # Optional: Multipath line
    multipath = None
    if idx < len(lines) and (mp := _MULTIPATH_RE.match(lines[idx])):
        multipath = mp.group(1)
        idx += 1

    return (
        raw_prefix,
        version,
        bestpath,
        paths_available,
        best_path,
        table,
        rib_failure,
        multipath,
        no_best_path,
        flag,
        idx,
    )


def _parse_paths_line(
    lines: list[str], idx: int
) -> tuple[int | None, int | None, str | None, str | None, bool, int]:
    """Parse the 'Paths:' line.

    Returns (available, best, table, rib_failure, no_best_path, idx).
    """
    if idx >= len(lines):
        return None, None, None, None, False, idx
    pm = _PATHS_RE.match(lines[idx])
    if pm:
        extra = pm.group(4)
        rib_failure = extra.strip() if extra and "RIB-failure" in extra else None
        avail = int(pm.group(1))
        best = int(pm.group(2))
        return avail, best, pm.group(3), rib_failure, False, idx + 1
    # Check for "no best path" variant
    nbp = _PATHS_NO_BEST_RE.match(lines[idx])
    if nbp:
        return int(nbp.group(1)), None, None, None, True, idx + 1
    return None, None, None, None, False, idx


def _apply_paths_summary(
    route: RouteEntry,
    paths_available: int | None,
    best_path: int | None,
    no_best_path: bool,
    table: str | None,
) -> None:
    if paths_available is not None:
        route["paths_available"] = paths_available
    if no_best_path:
        route["no_best_path"] = True
    elif best_path is not None:
        route["best_path"] = best_path
    if best_path is not None and table is None:
        route["no_table"] = True
    elif table:
        route["table"] = table


def _parse_route_block(lines: list[str], idx: int) -> tuple[str, RouteEntry, int]:
    """Parse a single BGP route block.

    Returns (prefix, route_entry, next_line_index).
    """
    (
        raw_prefix,
        version,
        bestpath,
        paths_available,
        best_path,
        table,
        rib_failure,
        multipath,
        no_best_path,
        flag,
        idx,
    ) = _parse_route_header(lines, idx)

    # Parse "Advertised to" / "Not advertised" lines
    advertised_groups, not_advertised_to_any, idx = _parse_advertised_lines(lines, idx)

    # Parse individual paths
    paths: list[PathEntry] = []
    idx = _parse_all_paths(lines, idx, paths)

    # Strip RD prefix from the route key for cleaner output
    prefix = _strip_rd_prefix(raw_prefix)

    route: RouteEntry = {"version": version}
    _apply_paths_summary(route, paths_available, best_path, no_best_path, table)
    if paths or paths_available == 0:
        route["paths"] = paths
        _set_best_paths(route)
    if not_advertised_to_any:
        route["not_advertised_to_any_peer"] = True
    if advertised_groups:
        route["advertised_to_update_groups"] = advertised_groups
    if flag:
        route["flag"] = flag
    if rib_failure:
        route["rib_failure"] = rib_failure
    if multipath:
        route["multipath"] = multipath
    if bestpath:
        route["bestpath"] = bestpath

    return prefix, route, idx


def _set_best_paths(route: RouteEntry) -> None:
    paths = route.get("paths", [])
    best_path = route.get("best_path")
    # Header positions are reliable only when every advertised path was parsed.
    if len(paths) == route.get("paths_available") and (
        route.get("no_best_path")
        or (best_path is not None and 1 <= best_path <= len(paths))
    ):
        for position, path in enumerate(paths, start=1):
            path.setdefault("best", position == best_path)


def _is_update_group_line(text: str) -> bool:
    """Return True if text contains only digits and spaces (update group IDs)."""
    return all(c.isdigit() or c.isspace() for c in text)


def _parse_advertised_lines(lines: list[str], idx: int) -> tuple[list[int], bool, int]:
    """Parse 'Advertised to' and 'Not advertised' block lines.

    Returns (update_group_ids, not_advertised_to_any_peer, next_idx).
    """
    update_groups: list[int] = []
    not_advertised = False

    while idx < len(lines):
        stripped = lines[idx].strip()
        if not stripped:
            idx += 1
            continue
        if stripped.startswith("Not advertised to any peer"):
            not_advertised = True
            idx += 1
            continue
        if stripped.startswith(("Advertised to", "Not advertised")):
            idx += 1
            # Parse update-group ID lines that follow
            while idx < len(lines):
                next_stripped = lines[idx].strip()
                if not next_stripped:
                    idx += 1
                    break
                if _is_update_group_line(next_stripped):
                    update_groups.extend(int(x) for x in next_stripped.split())
                    idx += 1
                    continue
                break
            continue
        break

    return update_groups, not_advertised, idx


def _parse_all_paths(lines: list[str], idx: int, paths: list[PathEntry]) -> int:
    """Parse all path entries for a route. Returns next line index."""
    while idx < len(lines):
        stripped = lines[idx].strip()
        if not stripped:
            idx += 1
            continue

        # Check for section boundaries
        if stripped.startswith("BGP routing table entry"):
            break
        if stripped.startswith("For address family:"):
            break
        if stripped.startswith("Route Distinguisher:"):
            break

        epoch_match = _REFRESH_EPOCH_RE.match(stripped)
        if epoch_match:
            refresh_epoch = int(epoch_match.group(1))
            idx += 1
            path_entry, idx = _parse_path_attributes(lines, idx)
            if path_entry:
                path_entry["refresh_epoch"] = refresh_epoch
                paths.append(path_entry)
            continue

        # Skip any other unrecognized lines
        idx += 1

    return idx


def _strip_rd_prefix(prefix: str) -> str:
    """Strip route distinguisher prefix from a route prefix.

    Examples:
        '100:100:10.229.11.11/32' -> '10.229.11.11/32'
        '10.100.1.1:3014:0.0.0.0/0' -> '0.0.0.0/0'
        '[5][65535:1][0][24][10.36.3.0]/17' -> '[5][65535:1][0][24][10.36.3.0]/17'
        '2001:1:1:1::1/128' -> '2001:1:1:1::1/128'
    """
    # EVPN prefixes with brackets are never stripped
    if prefix.startswith("["):
        return prefix
    # VPN RD formats: N:N: or IP:N: before the actual prefix
    # Match RD patterns like 100:100: or 10.100.1.1:3014:
    rd_match = re.match(r"^(\S+:\d+:)(.+)$", prefix)
    if rd_match:
        candidate = rd_match.group(2)
        # If the remainder looks like an IPv4 prefix, strip the RD
        if re.match(r"^\d{1,3}\.", candidate):
            return candidate
    return prefix


def _parse_address_family(
    lines: list[str], idx: int
) -> tuple[AddressFamilyEntry | None, int]:
    """Parse all content within a single address family section.

    Returns (address family entry, next line index).
    """
    direct_routes: dict[str, RouteEntry] = {}
    route_distinguishers: dict[str, RouteDistinguisherEntry] = {}
    current_rd: str | None = None
    current_vrf: str | None = None
    current_routes: dict[str, RouteEntry] = {}

    while idx < len(lines):
        stripped = lines[idx].strip()

        if not stripped:
            idx += 1
            continue

        # New address family = end of this one
        if stripped.startswith("For address family:"):
            break

        # Route Distinguisher
        rd_match = _RD_RE.match(stripped)
        if rd_match:
            current_routes = _flush_current_rd(
                route_distinguishers,
                current_rd,
                current_vrf,
                current_routes,
            )
            current_rd = rd_match.group(1)
            current_vrf = rd_match.group(2)
            idx += 1
            continue

        # Route entry
        if stripped.startswith("BGP routing table entry"):
            prefix, route, idx = _parse_route_block(lines, idx)
            if current_rd is None:
                direct_routes[prefix] = route
            else:
                current_routes[prefix] = route
            continue

        # Skip noise
        idx += 1

    _flush_current_rd(route_distinguishers, current_rd, current_vrf, current_routes)

    entry: AddressFamilyEntry = {}
    if direct_routes:
        entry["routes"] = direct_routes
    if route_distinguishers:
        entry["route_distinguishers"] = route_distinguishers

    return (entry or None), idx


def _build_rd_entry(
    vrf: str | None,
    routes: dict[str, RouteEntry],
) -> RouteDistinguisherEntry:
    """Build a RouteDistinguisherEntry with optional VRF."""
    entry: RouteDistinguisherEntry = {"routes": routes}
    if vrf is not None:
        entry["default_vrf"] = vrf
    return entry


def _flush_current_rd(
    route_distinguishers: dict[str, RouteDistinguisherEntry],
    rd: str | None,
    vrf: str | None,
    routes: dict[str, RouteEntry],
) -> dict[str, RouteEntry]:
    """Store the current RD block if it has routes and reset state."""
    if rd is not None and routes:
        _merge_rd_entry(route_distinguishers, rd, vrf, routes)
        return {}
    return routes


def _merge_rd_entry(
    route_distinguishers: dict[str, RouteDistinguisherEntry],
    rd: str,
    vrf: str | None,
    routes: dict[str, RouteEntry],
) -> None:
    """Merge routes into a Route Distinguisher entry."""
    entry = route_distinguishers.setdefault(rd, {"routes": {}})
    entry["rd"] = rd
    if vrf is not None:
        entry["default_vrf"] = vrf
    entry["routes"].update(routes)


def _merge_address_family_entry(
    current: AddressFamilyEntry,
    new: AddressFamilyEntry,
) -> AddressFamilyEntry:
    """Merge parsed address family data from repeated sections."""
    merged: AddressFamilyEntry = {}

    if "routes" in current or "routes" in new:
        merged["routes"] = {
            **current.get("routes", {}),
            **new.get("routes", {}),
        }

    merged_rds: dict[str, RouteDistinguisherEntry] = {}
    for rd, rd_entry in current.get("route_distinguishers", {}).items():
        merged_rds[rd] = _copy_rd_entry(rd_entry)
    for rd, rd_entry in new.get("route_distinguishers", {}).items():
        if rd not in merged_rds:
            merged_rds[rd] = _copy_rd_entry(rd_entry)
            continue
        if "default_vrf" in rd_entry:
            merged_rds[rd]["default_vrf"] = rd_entry["default_vrf"]
        if "rd" in rd_entry:
            merged_rds[rd]["rd"] = rd_entry["rd"]
        merged_rds[rd]["routes"].update(rd_entry["routes"])

    if merged_rds:
        merged["route_distinguishers"] = merged_rds

    return merged


def _copy_rd_entry(rd_entry: RouteDistinguisherEntry) -> RouteDistinguisherEntry:
    """Return a copy of a Route Distinguisher entry."""
    copied: RouteDistinguisherEntry = {"routes": dict(rd_entry["routes"])}
    if "default_vrf" in rd_entry:
        copied["default_vrf"] = rd_entry["default_vrf"]
    if "rd" in rd_entry:
        copied["rd"] = rd_entry["rd"]
    return copied


def _unheaded_ipv4(output: str) -> dict[str, AddressFamilyEntry]:
    # Scoped detail shares the path types above and reads the same unheaded
    # route blocks. Defer the import until both parser modules are loaded.
    from muninn.parsers.iosxe.show_bgp_detail import _route

    lines = [line for line in cli_lines(output) if not _is_noise_line(line)]
    routes: dict[str, RouteEntry] = {}
    index = 0
    while index < len(lines):
        header = lines[index]
        prefix, entry, index = _route(lines, index)
        if not re.fullmatch(IPV4_PREFIX, prefix) or "version" not in entry:
            raise ValueError(f"Invalid IPv4 entry: {header}")
        # A bare IPv4 entry has no VPN-only route or path attributes.
        if entry.keys() - RouteEntry.__annotations__.keys() or any(
            path.keys() - PathEntry.__annotations__.keys()
            for path in entry.get("paths", [])
        ):
            raise ValueError(f"Unexpected VPN attribute in IPv4 entry: {header}")
        route = cast(RouteEntry, entry)
        if not present(route.get("flag")):
            route.pop("flag", None)
        if not present(route.get("multipath")):
            route.pop("multipath", None)
        _set_best_paths(route)
        add(routes, prefix, route, header)
    return {"IPv4 Unicast": {"routes": routes}} if routes else {}


@register(OS.CISCO_IOSXE, "show bgp all detail")
@register(OS.CISCO_IOSXE, "show ip bgp all detail")
class ShowBgpAllDetailParser(
    BaseParser["ShowBgpAllDetailResult", "ShowBgpAllDetailResultWithNulls"]
):
    """Parser for 'show bgp all detail' on IOS-XE.

    Example output:
        For address family: IPv4 Unicast
        BGP routing table entry for 10.4.1.1/32, version 4
        Paths: (1 available, best #1, table default)
          0.0.0.0 from 0.0.0.0 (10.1.1.1)
            Origin incomplete, localpref 100, valid, sourced, best
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpAllDetailResult:
        """Parse 'show bgp all detail' output.

        Args:
            output: Raw CLI output from the command.

        Returns:
            Parsed data organized by address family.

        Raises:
            ValueError: If the output cannot be parsed.
        """
        lines = output.splitlines()
        address_families: dict[str, AddressFamilyEntry] = {}
        idx = 0

        while idx < len(lines):
            stripped = lines[idx].strip()

            if _is_noise_line(stripped):
                idx += 1
                continue

            af_match = _AF_HEADER_RE.match(stripped)
            if af_match:
                af_name = af_match.group(1)
                idx += 1
                af_entry, idx = _parse_address_family(lines, idx)
                if af_entry:
                    existing_entry = address_families.get(af_name)
                    if existing_entry is None:
                        address_families[af_name] = af_entry
                    else:
                        address_families[af_name] = _merge_address_family_entry(
                            existing_entry,
                            af_entry,
                        )
                continue

            idx += 1

        if not address_families:
            # A single IPv4 table can start directly with the prefix.
            address_families = _unheaded_ipv4(output)
        if not address_families:
            msg = "No BGP route detail entries found in output"
            raise ValueError(msg)

        return {"address_families": address_families}
