"""Parse IOS-XR show mpls traffic-eng tunnels."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, SourceAddress
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import check_new, fields, placeholder
from ._mpls import IP_ADDRESS, binding_sid

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mpls_traffic_eng_tunnels import (
        ShowMplsTrafficEngTunnelsResultWithNulls,
    )

PathOption = Annotated[str, SchemaDoc("Path option number.")]
TunnelName = Annotated[str, SchemaDoc("Tunnel name.")]
DestinationAddress = Annotated[str, SchemaDoc("Destination IP address.")]
TunnelId = Annotated[str, SchemaDoc("Tunnel ID.")]


Instance = Annotated[str, SchemaDoc("Tunnel instance number.")]
HopIndex = Annotated[str, SchemaDoc("Hop index printed in the path.")]


class Metrics(TypedDict, total=False):
    """Accumulative path metrics."""

    te: int
    igp: int
    delay: int


class OptionStatus(TypedDict, total=False):
    """Selection and calculation information for one configured option."""

    basis_for_setup: bool
    path_weight: int
    metrics: Metrics
    biased_metrics: Metrics
    reoptimization_in_progress: bool
    last_pcalc_error: str
    error_info: str


class History(TypedDict, total=False):
    """Current, reoptimizing or prior LSP history."""

    uptime: str
    since: str
    id: int
    path_option: int
    removal_trigger: str


class Tunnel(TypedDict, total=False):
    """Local head-end state and configured constraints."""

    destination: str
    ifhandle: str
    option_status: dict[PathOption, OptionStatus]
    g_pid: str
    g_pid_source: str
    bandwidth_requested_kbps: int
    requested_class_type: str
    creation_time: str
    creation_age: str
    source: str
    invalidation_timeout_source: str
    forward_class: int
    forward_class_state: str
    autoroute_destinations: int
    loadshare: int
    loadshare_type: str
    load_interval_seconds: int
    auto_capacity: str
    uptime: str
    since: str
    current_lsp: History
    reopt_lsp: History
    prior_lsp: History
    path_info: str
    node_hop_count: int
    hops: dict[HopIndex, str]
    signalled_name: str
    admin: str
    oper: str
    path: str
    signalling: str
    options: dict[PathOption, str]
    bandwidth_kbps: int
    class_type: str
    setup_priority: int
    hold_priority: int
    affinity: str
    autoroute: str
    lockdown: str
    fast_reroute: str
    protection_desired: str
    path_protection: str
    metric_type: str
    hop_limit: str
    cost_limit: str
    auto_bw: str
    soft_preemption: str
    bfd: str
    forwarding_adjacency: str
    tiebreaker: str
    delay_limit: str
    delay_measurement: str
    invalidation_timeout_ms: int
    invalidation_action: str
    self_ping: str
    reoptimize_on_affinity_failure: str


class FlowSpec(TypedDict, total=False):
    """Traffic or reservation parameters."""

    average_rate_kbits: int
    burst_bytes: int
    peak_rate_kbits: int


class RemoteLsp(TypedDict, total=False):
    """One signalled LSP, including path and reservation parameters."""

    status: str
    signalling: str
    tunnel_name: str
    tunnel_role: str
    in_interface: str
    in_label: int | str
    extended_id: str
    upstream_router_id: str
    local_router_id: str
    bandwidth_kbps: int
    class_type: str
    setup_priority: int
    hold_priority: int
    dste_class: int | str
    srlgs: str
    incoming_address: str
    explicit_route: list[str]
    path_record_route: str
    reservation_record_route: str
    tspec: FlowSpec
    fspec: FlowSpec
    local_protection: bool
    node_protection: bool
    bandwidth_protection: bool
    soft_preemption_desired: bool


class Displayed(TypedDict, total=False):
    """Displayed and total tunnel counts."""

    heads: int
    total_heads: int
    midpoints: int
    total_midpoints: int
    tails: int
    total_tails: int
    up: int
    down: int
    recovering: int
    recovered: int


class RemoteTunnel(TypedDict):
    """State of each simultaneous LSP for this tunnel."""

    signalling: list[str]
    lsps: NotRequired[dict[Instance, RemoteLsp]]


class ShowMplsTrafficEngTunnelsResult(TypedDict, total=False):
    """Heads by interface and remote sessions by source, destination and tunnel ID."""

    displayed: Displayed
    heads: dict[TunnelName, Tunnel]
    remote: dict[SourceAddress, dict[DestinationAddress, dict[TunnelId, RemoteTunnel]]]


_STATUS = re.compile(
    r"Admin:\s*(.+?)\s+Oper:\s*(.+?)\s+Path:\s*(.+?)\s+Signalling:\s*(.+)"
)
_BW = re.compile(
    r"Bandwidth:\s+(\d+) kbps \((\w+)\) Priority:\s+(\d+)\s+(\d+) Affinity:\s+(\S+)"
)
_OPTION = re.compile(r"path option (\d+),\s+type (.+?)(?:\s+\(Basis for Setup.*)?$")


_METRICS = (r"TE (?P<n_te>\S+) IGP (?P<n_igp>\S+) Delay (?P<n_delay>\S+)",)
_OPTION_FIELDS = (r"Last PCALC Error: (?P<last_pcalc_error>.+)",)


def _option(tunnel: Tunnel, m: re.Match[str]) -> OptionStatus:
    # Old and reoptimized LSPs can display the same configured option.
    options = tunnel.setdefault("options", {})
    if options.setdefault(m[1], m[2]) != m[2]:
        raise ValueError(f"Conflicting definitions for one path option: {m[0]}")
    status = tunnel.get("option_status", {}).get(m[1], OptionStatus())
    if "(Basis for Setup" in m[0]:
        status["basis_for_setup"] = True
        if "path weight " in m[0] and not fields(
            status, m[0], (r".*path weight (?P<n_path_weight>[^)]+)\)",)
        ):
            raise ValueError(m[0])
    return status


def _option_field(status: OptionStatus, line: str) -> None:
    if m := re.fullmatch(r"Accumulative (biased )?metrics: (.+)", line):
        metrics = Metrics()
        if not fields(metrics, m[2], _METRICS):
            raise ValueError(line)
        if not metrics:
            return
        check_new(status, "biased_metrics" if m[1] else "metrics", line)
        if m[1]:
            status["biased_metrics"] = metrics
        else:
            status["metrics"] = metrics
    elif line == "reoptimization in progress":
        status["reoptimization_in_progress"] = True
    else:
        if "last_pcalc_error" in status and line.startswith("Info: "):
            check_new(status, "error_info", line)
            status["error_info"] = line.removeprefix("Info: ")
        else:
            fields(status, line, _OPTION_FIELDS)


def _parse_line(tunnel: Tunnel, line: str) -> None:
    if m := _STATUS.fullmatch(line):
        tunnel["admin"], tunnel["oper"], tunnel["path"], tunnel["signalling"] = (
            m.groups()
        )
    elif m := _BW.fullmatch(line):
        tunnel["bandwidth_kbps"] = int(m[1])
        tunnel["class_type"] = m[2]
        tunnel["setup_priority"] = int(m[3])
        tunnel["hold_priority"] = int(m[4])
        tunnel["affinity"] = m[5]
    elif m := re.match(r"AutoRoute:\s+(.+?)\s+LockDown:\s+(\S+)", line):
        tunnel["autoroute"], tunnel["lockdown"] = m.groups()
    elif m := re.match(r"Fast Reroute: (.+?), Protection Desired: (.+)", line):
        tunnel["fast_reroute"] = m[1]
        if m[2] != "None":
            tunnel["protection_desired"] = m[2]
    else:
        label, _, value = line.partition(":")
        if key := _STRING_SETTINGS.get(label):
            # Keep the released string values, including literal state words.
            tunnel.update({key: value.strip()})
        else:
            fields(tunnel, line, _SETTINGS)


_STRING_SETTINGS = {
    "Signalled-Name": "signalled_name",
    "Path Protection": "path_protection",
    "Metric Type": "metric_type",
    "Hop-limit": "hop_limit",
    "Cost-limit": "cost_limit",
    "Auto-bw": "auto_bw",
    "Soft Preemption": "soft_preemption",
    "BFD Fast Detection": "bfd",
    "Forwarding-Adjacency": "forwarding_adjacency",
    "Tiebreaker": "tiebreaker",
    "Delay-limit": "delay_limit",
    "Delay-measurement": "delay_measurement",
    "Self-ping": "self_ping",
    "Reoptimization after affinity failure": "reoptimize_on_affinity_failure",
}
_SETTINGS = (
    r"Path-invalidation timeout:\s*(?P<n_invalidation_timeout_ms>\S+) msec"
    r"(?: \((?P<invalidation_timeout_source>.+)\))?, "
    r"Action: (?P<invalidation_action>.+)",
    r"G-PID: (?P<g_pid>\S+) \((?P<g_pid_source>.+)\)",
    r"Bandwidth Requested: (?P<n_bandwidth_requested_kbps>\S+) kbps\s+"
    r"(?P<requested_class_type>\S+)",
    r"Creation Time: (?P<creation_time>.+) \((?P<creation_age>\S+) ago\)",
    r"Source: (?P<source>.+)",
    r"Forward class: (?P<n_forward_class>\S+) \((?P<forward_class_state>.+)\)",
    r"Autoroute Destinations: (?P<n_autoroute_destinations>.+)",
    r"Loadshare:\s+(?P<n_loadshare>\S+) (?P<loadshare_type>.+)",
    r"Load-interval: (?P<n_load_interval_seconds>\S+) seconds",
    r"Auto-Capacity: (?P<auto_capacity>.+?):?",
)
_HISTORY = (
    r"Uptime: (?P<uptime>\S+) \(since (?P<since>.+)\)",
    r"ID: (?P<n_id>\S+) Path Option: (?P<n_path_option>.+)",
    r"Removal Trigger: (?P<removal_trigger>.+)",
)
_PATH = (
    r"Tunnel has been up for: (?P<uptime>\S+) \(since (?P<since>.+)\)",
    r"Path info \((?P<path_info>.+)\):",
    r"Node hop count: (?P<n_node_hop_count>.+)",
)


def _hop(tunnel: Tunnel, line: str) -> None:
    m = re.fullmatch(r"Hop(\d+): (.+)", line)
    if not m:
        raise ValueError(line)
    if placeholder(m[2]):
        return
    if not re.fullmatch(IP_ADDRESS, m[2]):
        raise ValueError(line)
    hops = tunnel.setdefault("hops", {})
    check_new(hops, m[1], line)
    hops[m[1]] = m[2]


def _history(tunnel: Tunnel, lines: list[str]) -> None:
    history = None
    for line in lines:
        if line == "Current LSP:":
            check_new(tunnel, "current_lsp", line)
            history = tunnel["current_lsp"] = History()
        elif line == "Reopt. LSP:":
            check_new(tunnel, "reopt_lsp", line)
            history = tunnel["reopt_lsp"] = History()
        elif line == "Prior LSP:":
            check_new(tunnel, "prior_lsp", line)
            history = tunnel["prior_lsp"] = History()
        elif re.match(r"Hop\d+", line):
            _hop(tunnel, line)
        elif not fields(tunnel, line, _PATH) and history is not None:
            fields(history, line, _HISTORY)


def _head(tunnel: Tunnel, block: str) -> None:
    header, *lines = map(str.strip, block.splitlines())
    if (m := re.search(r"Ifhandle:\s*(\S+)", header)) and not placeholder(m[1]):
        tunnel["ifhandle"] = m[1]
    option = None
    status = OptionStatus()
    for index, line in enumerate(lines):
        if line == "History:" or line.startswith("Path info ("):
            _history(tunnel, lines[index:])
            break
        if m := _OPTION.fullmatch(line):
            option = m[1]
            status = _option(tunnel, m)
        elif re.match(r"path option \S+,", line):
            raise ValueError(line)
        else:
            _parse_line(tunnel, line)
            if option is not None:
                _option_field(status, line)
        if option is not None and status:
            tunnel.setdefault("option_status", {})[option] = status


_REMOTE = (
    r"Tunnel Name: (?P<tunnel_name>.+?)(?:\s+Tunnel Role: (?P<tunnel_role>.+))?",
    r"Tunnel Role: (?P<tunnel_role>.+)",
    r"Router-IDs: upstream\s+(?P<upstream_router_id>\S+)",
    rf"local\s+(?P<local_router_id>{IP_ADDRESS})",
    r"SRLGs: (?P<srlgs>.+)",
    r"Incoming Address: (?P<incoming_address>.+)",
)
_SPEC = (
    r".spec: avg rate=(?P<n_average_rate_kbits>\S+) kbits, "
    r"burst=(?P<n_burst_bytes>\S+) bytes, peak rate=(?P<n_peak_rate_kbits>\S+) kbits",
)
_REMOTE_BW = (
    r"Bandwidth:\s+(?P<n_bandwidth_kbps>\S+) kbps \((?P<class_type>\S+)\) "
    r"Priority:\s+(?P<n_setup_priority>\S+)\s+(?P<n_hold_priority>\S+)",
)


def _bandwidth(lsp: RemoteLsp, line: str) -> None:
    bw, _, dste = line.partition(" DSTE-class:")
    dste = dste.strip()
    if not fields(lsp, bw, _REMOTE_BW):
        raise ValueError(line)
    if dste and not placeholder(dste):
        lsp["dste_class"] = int(dste) if dste.isdecimal() else dste


def _in_label(lsp: RemoteLsp, m: re.Match[str]) -> None:
    if not placeholder(m[1]):
        check_new(lsp, "in_interface", m[0])
        lsp["in_interface"] = canonical_interface_name(m[1], os=OS.CISCO_IOSXR)
    if m[2] and not placeholder(m[2]):
        check_new(lsp, "in_label", m[0])
        lsp["in_label"] = binding_sid(m[2])


def _remote_field(lsp: RemoteLsp, line: str) -> None:
    if fields(lsp, line, _REMOTE):
        return
    if m := re.fullmatch(r"InLabel: (\S+),\s*(.*)", line):
        _in_label(lsp, m)
    elif line.startswith("Bandwidth:"):
        _bandwidth(lsp, line)
    elif line.startswith(("Tspec:", "Fspec:")):
        spec = FlowSpec()
        if not fields(spec, line, _SPEC):
            raise ValueError(line)
        if not spec:
            return
        check_new(lsp, line[:5].lower(), line)
        if line.startswith("Tspec:"):
            lsp["tspec"] = spec
        else:
            lsp["fspec"] = spec
    elif line.startswith(("Session Attributes:", "Soft Preemption Desired:")):
        _attributes(lsp, line)
    elif line.startswith(("InLabel:", "Tunnel Name:")):
        raise ValueError(line)


def _attributes(lsp: RemoteLsp, line: str) -> None:
    # These are RSVP session flag bits. "Not Set" explicitly clears a flag.
    for part in line.removeprefix("Session Attributes: ").split(", "):
        name, _, value = part.partition(": ")
        key = {
            "Local Prot": "local_protection",
            "Node Prot": "node_protection",
            "BW Prot": "bandwidth_protection",
            "Soft Preemption Desired": "soft_preemption_desired",
        }.get(name)
        if key is None or (value != "Not Set" and placeholder(value)):
            continue
        check_new(lsp, key, line)
        if value not in {"Set", "Not Set"}:
            raise ValueError(line)
        lsp.update({key: value == "Set"})


def _remote_details(lsp: RemoteLsp, block: str) -> None:
    reservation = False
    for line in map(str.strip, block.splitlines()):
        if line.startswith("Resv Info:"):
            reservation = True
        elif line == "Explicit Route:":
            check_new(lsp, "explicit_route", line)
            lsp["explicit_route"] = []
        elif "explicit_route" in lsp and re.fullmatch(rf"\S+, {IP_ADDRESS}", line):
            lsp["explicit_route"].append(line)
        elif "explicit_route" in lsp and re.match(r"[^\s:,]+,", line):
            raise ValueError(line)
        elif line.startswith("Record Route:"):
            key = "reservation_record_route" if reservation else "path_record_route"
            fields(lsp, line, (rf"Record Route: (?P<{key}>.+)",))
        else:
            _remote_field(lsp, line)


def _remote(result: ShowMplsTrafficEngTunnelsResult, block: str) -> None:
    state = re.search(r"Signaling State:[ \t]*(\S+)", block)
    session = re.search(r"Src (\S+) Dst (\S+), Tun ID (\d+),", block)
    if not state or not session:
        row = re.search(r"(?m)^\s*Src .+", block)
        raise ValueError(
            row[0].strip() if row and not session else block.splitlines()[0]
        )
    source, destination, number = session.groups()
    tunnels = (
        result.setdefault("remote", {})
        .setdefault(source, {})
        .setdefault(destination, {})
    )
    remote = tunnels.setdefault(number, RemoteTunnel(signalling=[]))
    remote["signalling"].append(state[1])
    _remote_lsp(remote, block, state[1], session)


def _remote_lsp(
    remote: RemoteTunnel, block: str, state: str, session: re.Match[str]
) -> None:
    header = re.match(
        r"LSP Tunnel (\S+) (\d+) \[(\d+)\] is (.+?), Signaling State:", block
    )
    if not header:
        if re.match(r"LSP Tunnel \S+ \S+ \[", block):
            raise ValueError(block.splitlines()[0])
        return
    if (header[1], header[2]) != (session[1], session[3]):
        raise ValueError(session[0])
    lsps = remote.setdefault("lsps", {})
    check_new(lsps, header[3], header[0])
    lsp = lsps[header[3]] = RemoteLsp(status=header[4], signalling=state)
    if ids := re.search(r"Tun Inst (\S+), Ext ID (\S+)", block):
        if not placeholder(ids[1]) and ids[1] != header[3]:
            raise ValueError(ids[0])
        if not placeholder(ids[2]):
            lsp["extended_id"] = ids[2]
    _remote_details(lsp, block)


_COUNTS = (
    r"Displayed (?P<n_heads>\S+) \(of (?P<n_total_heads>\S+)\) heads, "
    r"(?P<n_midpoints>\S+) \(of (?P<n_total_midpoints>\S+)\) midpoints, "
    r"(?P<n_tails>\S+) \(of (?P<n_total_tails>\S+)\) tails",
    r"Displayed (?P<n_up>\S+) up, (?P<n_down>\S+) down, "
    r"(?P<n_recovering>\S+) recovering, (?P<n_recovered>\S+) recovered heads",
)


class _MplsTrafficEngTunnelsTable:
    """Parse tunnel configuration, path options and signalling state."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @staticmethod
    def _parse(output: str) -> ShowMplsTrafficEngTunnelsResult:
        result = ShowMplsTrafficEngTunnelsResult()
        headers = (
            r"(?m)(?=^(?:Name:\s+\S+\s+Destination:|"
            r"LSP Tunnel (?:\S+ \S+ \[|.*Signaling State:)))"
        )
        for block in re.split(headers, output)[1:]:
            if block.startswith("LSP Tunnel "):
                _remote(result, block)
            elif match := re.match(r"Name:\s+(\S+)\s+Destination:\s+(\S+)", block):
                name, destination = match.groups()
                heads = result.setdefault("heads", {})
                check_new(heads, name, match[0])
                tunnel = heads[name] = Tunnel(destination=destination)
                _head(tunnel, block)
        if not result:
            raise ValueError(
                "No tunnel configuration, path options and signalling state found"
            )
        counts = Displayed()
        for line in re.findall(r"(?m)^Displayed .+", output):
            fields(counts, line.strip(), _COUNTS)
        if counts:
            result["displayed"] = counts
        return result


@register(OS.CISCO_IOSXR, r"show mpls traffic-eng tunnels (?P<tunnel>\d+)")
@register(OS.CISCO_IOSXR, "show mpls traffic-eng tunnels")
class ShowMplsTrafficEngTunnelsParser(
    _MplsTrafficEngTunnelsTable,
    BaseParser[
        ShowMplsTrafficEngTunnelsResult, "ShowMplsTrafficEngTunnelsResultWithNulls"
    ],
):
    """Parse the full table."""

    @classmethod
    def parse(cls, output: str) -> ShowMplsTrafficEngTunnelsResult:
        """Read all displayed entries."""
        return cls._parse(output)


@register(OS.CISCO_IOSXR, r"show mpls traffic-eng tunnel (?P<tunnel>\d+)")
class ShowMplsTrafficEngTunnelParser(
    _MplsTrafficEngTunnelsTable,
    BaseParser[
        ShowMplsTrafficEngTunnelsResult, "ShowMplsTrafficEngTunnelsResultWithNulls"
    ],
):
    """Read additional path-selection constraints on a numbered tunnel."""

    @classmethod
    def parse(cls, output: str) -> ShowMplsTrafficEngTunnelsResult:
        """Read the filtered output including additional detail fields."""
        return cls._parse(output)
