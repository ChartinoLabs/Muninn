"""Parser for 'show isis interface' command on Cisco IOS-XR."""

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import (
    check_new,
    fields,
    placeholder,
    without_prompt,
)
from muninn.parsers.cisco_iosxr._igp_lines import MISSING, NUMBER
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName, IsisInstance, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_isis_interface import (
        ShowIsisInterfaceResultWithNulls,
    )


StackType = Annotated[str, SchemaDoc("MPLS label stack type, such as PRI or BKP.")]


class InterfaceFamily(TypedDict):
    """Address family status and addresses on one interface."""

    state: str
    protocol_state: NotRequired[str]
    forwarding_addresses: NotRequired[str]
    global_prefixes: NotRequired[str]
    global_prefixes_reason: NotRequired[str]


class IsisTopologyEntry(TypedDict):
    """Schema for a per-topology section within an IS-IS interface."""

    enabled: NotRequired[bool]
    state: NotRequired[str]
    adjacency_formation: NotRequired[str]
    prefix_advertisement: NotRequired[str]
    metric_l1: NotRequired[int]
    metric_l2: NotRequired[int]
    weight_l1: NotRequired[int]
    weight_l2: NotRequired[int]
    ldp_sync_l1: NotRequired[str]
    ldp_sync_l2: NotRequired[str]
    mpls_max_label_stack: NotRequired[dict[StackType, int]]
    ldpv4_sync_status: NotRequired[str]
    frr_type_l1: NotRequired[str]
    frr_type_l2: NotRequired[str]
    frr_l1: NotRequired[str]
    frr_l2: NotRequired[str]


class IsisInterfaceEntry(TypedDict):
    """Schema for a single IS-IS interface entry."""

    state: str
    adjacency_formation: NotRequired[str]
    prefix_advertisement: NotRequired[str]
    circuit_type: NotRequired[str]
    circuit_type_configured: NotRequired[str]
    media_type: NotRequired[str]
    circuit_number: NotRequired[int]
    extended_circuit_number: NotRequired[int]
    bandwidth: NotRequired[int]
    ipv4_bfd: NotRequired[str]
    ipv6_bfd: NotRequired[str]
    bfd_min_interval: NotRequired[int]
    bfd_multiplier: NotRequired[int]
    level2_lan_id: NotRequired[str]
    level2_priority_local: NotRequired[int]
    level2_priority_dis: NotRequired[int]
    level2_priority_dis_reason: NotRequired[str]
    level2_next_lan_iih_seconds: NotRequired[int]
    level2_lsp_pacing_interval_ms: NotRequired[int]
    level2_psnp_entry_queue_size: NotRequired[int]
    level2_adjacency_count: NotRequired[int]
    level2_hello_interval: NotRequired[str]
    level2_hello_multiplier: NotRequired[int]
    level1_lan_id: NotRequired[str]
    level1_priority_local: NotRequired[int]
    level1_priority_dis: NotRequired[int]
    level1_priority_dis_reason: NotRequired[str]
    level1_next_lan_iih_seconds: NotRequired[int]
    level1_lsp_pacing_interval_ms: NotRequired[int]
    level1_psnp_entry_queue_size: NotRequired[int]
    level1_adjacency_count: NotRequired[int]
    level1_hello_interval: NotRequired[str]
    level1_hello_multiplier: NotRequired[int]
    clns_protocol_state: NotRequired[str]
    clns_mtu: NotRequired[int]
    clns_mtu_status: NotRequired[str]
    all_level_1_iss: NotRequired[bool]
    all_level_2_iss: NotRequired[bool]
    rsi_srlg: NotRequired[str]
    address_families: NotRequired[dict[AddressFamily, InterfaceFamily]]
    lsp_transmit_timer_ms: NotRequired[int]
    lsp_transmission: NotRequired[str]
    back_to_back_lsps: NotRequired[int]
    back_to_back_interval_ms: NotRequired[int]
    clns_snpa: NotRequired[str]
    topologies: NotRequired[dict[AddressFamily, IsisTopologyEntry]]


class ShowIsisInterfaceResult(TypedDict):
    """Schema for 'show isis interface' parsed output.

    Top-level keys are IS-IS instance IDs. Each instance maps interface
    names to their IS-IS interface details.
    """

    instances: dict[IsisInstance, dict[InterfaceName, IsisInterfaceEntry]]


# Instance header: "IS-IS <tag> Interfaces"
_INSTANCE_PATTERN = re.compile(r"^IS-IS\s+(?P<instance>\S+)\s+Interfaces\s*$")

# Interface header: "<InterfaceName>  Enabled|Disabled ..."
_INTERFACE_PATTERN = re.compile(
    r"^(?P<interface>\S+)\s+"
    r"(?P<state>Enabled|Disabled)"
    r"(?:\s+\((?P<reason>[^)]+)\))?\s*$"
)

_CLASSIC_INTERFACE = re.compile(
    r"^(?P<interface>[A-Za-z][\w-]*\d\S*)\s+"
    r"(?P<state>\S+)"
    r"(?:\s+\((?P<reason>[^)]+)\))?\s*$"
)

# Topology header: "IPv4 Unicast Topology:" or "IPv6 Unicast Topology:"
_TOPOLOGY_PATTERN = re.compile(
    r"^\s+(?P<topology>IPv[46]\s+\w+)\s+Topology:\s+(?P<state>\S+)"
)

# Metric pattern: "Metric (L1/L2):         10/10"
_METRIC_PATTERN = re.compile(r"^\s+Metric\s+\(L1/L2\):\s+(?P<l1>\d+)/(?P<l2>\d+)")

# Weight pattern: "Weight (L1/L2):         0/0"
_WEIGHT_PATTERN = re.compile(r"^\s+Weight\s+\(L1/L2\):\s+(?P<l1>\d+)/(?P<l2>\d+)")

# LDP Sync pattern: "MPLS LDP Sync (L1/L2):  Disabled/Disabled"
_LDP_SYNC_PATTERN = re.compile(
    r"^\s+MPLS LDP Sync\s+\(L1/L2\):\s+(?P<l1>\S+)/(?P<l2>\S+)"
)

# FRR pattern
_FRR_PATTERN = re.compile(
    r"^\s+FRR\s+\(L1/L2\):\s+L1\s+(?P<l1>.+?)\s{2,}L2\s+(?P<l2>.+?)\s*$"
)

# Circuit type
_CIRCUIT_TYPE_PATTERN = re.compile(
    r"^\s+Circuit Type:\s+(?P<type>\S+)"
    r"(?:\s+\(Configured:\s+(?P<configured>\S+)\))?\s*$"
)

# Level header: "Level-2" or "Level-1"
_LEVEL_PATTERN = re.compile(r"^\s+Level-(?P<level>[12])\s*$")

# Adjacency Count
_ADJ_COUNT_PATTERN = re.compile(r"^\s+Adjacency Count:\s+(?P<count>\d+)\s*$")

# Hello Interval
_HELLO_INTERVAL_PATTERN = re.compile(
    r"^\s+Hello Interval:\s+(?P<interval>\d+\s*\S*)\s*$"
)

# Hello Multiplier
_HELLO_MULTIPLIER_PATTERN = re.compile(
    r"^\s+Hello Multiplier:\s+(?P<multiplier>\d+)\s*$"
)

# Two-space indent section boundary (not four-space indented)
_SECTION_BOUNDARY = re.compile(r"^  \S")
_DEEP_INDENT = re.compile(r"^    ")


@dataclass
class _ParseState:
    """Mutable parse state passed between helper methods."""

    instances: dict[str, dict[str, IsisInterfaceEntry]] = field(default_factory=dict)
    current_instance: str | None = None
    current_interface: IsisInterfaceEntry | None = None
    topology_name: str | None = None
    topology: IsisTopologyEntry | None = None
    current_level: int | None = None
    in_clns_section: bool = False
    family: InterfaceFamily | None = None
    classic: bool = False


def _classic_level(line: str, intf: IsisInterfaceEntry, level: int) -> None:
    if not fields(
        intf,
        line,
        (
            rf"Adjacency Count:\s+(?P<n_level{level}_adjacency_count>.+)",
            rf"Hello Multiplier:\s+(?P<n_level{level}_hello_multiplier>.+)",
            r"Hello Interval:\s+"
            rf"(?P<level{level}_hello_interval>\d+\s*\S*|{MISSING})(?: s)?",
            rf"LAN ID:\s+(?P<level{level}_lan_id>\S+)",
            rf"Priority \(Local/DIS\):\s+(?P<n_level{level}_priority_local>{NUMBER})/"
            rf"(?P<n_level{level}_priority_dis>{NUMBER})"
            rf"(?: \((?P<level{level}_priority_dis_reason>.+)\))?",
            r"Next LAN IIH in:\s+"
            rf"(?P<n_level{level}_next_lan_iih_seconds>{NUMBER})(?: s)?",
            r"LSP Pacing Interval:\s+"
            rf"(?P<n_level{level}_lsp_pacing_interval_ms>{NUMBER})(?: ms)?",
            rf"PSNP Entry Queue Size:\s+(?P<n_level{level}_psnp_entry_queue_size>.+)",
        ),
    ):
        raise ValueError(line)


def _classic_topology(line: str, topo: IsisTopologyEntry) -> None:
    if stack := re.fullmatch(r"MPLS Max Label Stack:\s+(\S+) \((\w+(?:/\w+)*)\)", line):
        check_new(topo, "mpls_max_label_stack", line)
        depths = re.sub(r"(?i)n/a", "-", stack[1]).split("/")
        names = stack[2].split("/")
        if len(names) != len(depths) or len(set(names)) != len(names):
            raise ValueError(line)
        if any(not (placeholder(d) or d.isdecimal()) for d in depths):
            raise ValueError(line)
        topo["mpls_max_label_stack"] = {
            name: int(depth)
            for name, depth in zip(names, depths, strict=True)
            if depth.isdecimal()
        }
    elif not fields(
        topo,
        line,
        (
            r"Adjacency Formation:\s+(?P<adjacency_formation>.+)",
            r"Prefix Advertisement:\s+(?P<prefix_advertisement>.+)",
            r"MPLS LDP Sync \(L1/L2\):\s+(?P<ldp_sync_l1>\S+)/(?P<ldp_sync_l2>\S+)",
            r"FRR \(L1/L2\):\s+L1\s+(?P<frr_l1>.+?)\s{2,}L2\s+(?P<frr_l2>.+)",
            rf"Metric \(L1/L2\):\s+(?P<n_metric_l1>{NUMBER})/(?P<n_metric_l2>{NUMBER})",
            rf"Weight \(L1/L2\):\s+(?P<n_weight_l1>{NUMBER})/(?P<n_weight_l2>{NUMBER})",
            r"LDPv4 Sync Status:\s+(?P<ldpv4_sync_status>.+)",
            r"FRR Type:\s+(?P<frr_type_l1>.+?)\s{2,}(?P<frr_type_l2>.+)",
        ),
    ):
        raise ValueError(line)


def _set_mtu(intf: IsisInterfaceEntry, value: str) -> None:
    if value.isdecimal():
        intf["clns_mtu"] = int(value)
    elif not placeholder(value):
        intf["clns_mtu_status"] = value


def _classic_clns(line: str, intf: IsisInterfaceEntry) -> None:
    if fields(
        intf,
        line,
        (
            r"Protocol State:\s+(?P<clns_protocol_state>.+)",
            r"SNPA:\s+(?P<clns_snpa>.+)",
        ),
    ):
        return
    if mtu := re.fullmatch(r"MTU:\s+(.+)", line):
        check_new(intf, "clns_mtu", line)
        check_new(intf, "clns_mtu_status", line)
        _set_mtu(intf, mtu[1])
        return
    if line == "Layer-2 MCast Groups Membership:":
        return
    row = re.fullmatch(r"All Level-([12]) ISs:\s+(\S+)", line)
    if row and placeholder(row[2]):
        return
    if not row or row[2] not in {"Yes", "No"}:
        raise ValueError(line)
    check_new(intf, f"all_level_{row[1]}_iss", line)
    if row[1] == "1":
        intf["all_level_1_iss"] = row[2] == "Yes"
    else:
        intf["all_level_2_iss"] = row[2] == "Yes"


def _classic_field(line: str, state: _ParseState, intf: IsisInterfaceEntry) -> None:
    if af := re.fullmatch(r"(IPv[46]) Address Family:\s+(.+)", line):
        families = intf.setdefault("address_families", {})
        check_new(families, af[1], line)
        state.family = families[af[1]] = InterfaceFamily(state=af[2])
    elif state.family is not None and fields(
        state.family,
        line,
        (
            r"Protocol State:\s+(?P<protocol_state>.+)",
            r"Forwarding Address\(es\):\s+(?P<forwarding_addresses>.+)",
            r"Global Prefix\(es\):\s+(?P<global_prefixes>\S+)"
            r"(?: \((?P<global_prefixes_reason>.+)\))?",
        ),
    ):
        return
    elif not fields(
        intf,
        line,
        (
            r"Adjacency Formation:\s+(?P<adjacency_formation>.+)",
            r"Prefix Advertisement:\s+(?P<prefix_advertisement>.+)",
            r"IPv4 BFD:\s+(?P<ipv4_bfd>.+)",
            r"IPv6 BFD:\s+(?P<ipv6_bfd>.+)",
            r"BFD Min Interval:\s+(?P<n_bfd_min_interval>.+)",
            r"BFD Multiplier:\s+(?P<n_bfd_multiplier>.+)",
            r"Bandwidth:\s+(?P<n_bandwidth>.+)",
            r"Media Type:\s+(?P<media_type>.+)",
            r"Circuit Number:\s+(?P<n_circuit_number>.+)",
            r"RSI SRLG:\s+(?P<rsi_srlg>.+)",
            r"Circuit Type:\s+(?P<circuit_type>\S+)"
            r"(?: \(Interface circuit type is (?P<circuit_type_configured>\S+)\))?",
            r"LSP transmit timer expires in "
            rf"(?P<n_lsp_transmit_timer_ms>{NUMBER})(?: ms)?",
            r"LSP transmission is (?P<lsp_transmission>.+)",
            r"Can send up to (?P<n_back_to_back_lsps>.+) back-to-back LSPs "
            rf"in the next (?P<n_back_to_back_interval_ms>{NUMBER})(?: ms)?",
        ),
    ):
        raise ValueError(line)


def _topology_state(line: str, word: str, classic: bool) -> IsisTopologyEntry:
    if not classic:
        return {"enabled": word == "Enabled"}
    status = line.split(":", 1)[1].strip()
    topology: IsisTopologyEntry = {}
    if word in {"Enabled", "Disabled"}:
        topology["enabled"] = word == "Enabled"
    if status != word or ("enabled" not in topology and not placeholder(status)):
        topology["state"] = status
    return topology


@register(OS.CISCO_IOSXR, "show isis interface")
class ShowIsisInterfaceParser(
    BaseParser["ShowIsisInterfaceResult", "ShowIsisInterfaceResultWithNulls"]
):
    """Parser for 'show isis interface' command on IOS-XR.

    Parses IS-IS interface configuration and state information.
    Interfaces are grouped by IS-IS instance, then keyed by interface name.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.ISIS,
            ParserTag.ROUTING,
        }
    )

    @classmethod
    def parse(cls, output: str) -> "ShowIsisInterfaceResult":
        """Parse 'show isis interface' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed interface data grouped by IS-IS instance.

        Raises:
            ValueError: If no interfaces found in output.
        """
        # The released parser already accepts numeric-MTU replies and omits
        # several of their details. Preserve those results. A textual MTU
        # previously failed the entire reply, including its other interfaces.
        state = _ParseState(
            classic=bool(
                re.search(r"(?m)^[ \t]+MTU:[ \t]+[^\d\s]", output)
                and re.search(
                    r"Layer-2 MCast Groups Membership:|LSP transmit timer expires in "
                    r"|Interface circuit type is ",
                    output,
                )
            )
        )

        for line in without_prompt(output).splitlines():
            if not line.strip():
                continue
            cls._process_line(line, state)

        # Save final topology if pending
        if state.current_interface is not None:
            cls._save_topology(state)

        if not state.instances:
            msg = "No IS-IS interfaces found in output"
            raise ValueError(msg)

        return ShowIsisInterfaceResult(instances=state.instances)

    @classmethod
    def _process_line(cls, line: str, state: _ParseState) -> None:
        """Route a single line to the appropriate sub-parser."""
        # Instance header
        instance_match = _INSTANCE_PATTERN.match(line.strip())
        if instance_match:
            cls._handle_instance_header(instance_match, state)
            return

        # Interface header (non-indented line)
        if not line.startswith(" "):
            cls._handle_interface_header(line, state)
            return

        if state.current_interface is None:
            if state.classic and state.current_instance is not None:
                raise ValueError(line)
            return

        # Topology section content
        if state.topology is not None and cls._handle_topology_line(line, state):
            return

        # Level section content
        if state.current_level is not None and cls._handle_level_line(line, state):
            return

        # CLNS I/O section
        if cls._handle_clns_and_sections(line, state):
            return

        # Top-level interface fields
        cls._handle_interface_field(line, state)

    @classmethod
    def _handle_instance_header(cls, match: re.Match[str], state: _ParseState) -> None:
        """Process an IS-IS instance header line."""
        if state.classic:
            cls._save_topology(state)
        state.current_instance = match.group("instance")
        if state.current_instance not in state.instances:
            state.instances[state.current_instance] = {}
        state.current_interface = None
        state.topology_name = None
        state.topology = None
        state.current_level = None
        state.in_clns_section = False

    @classmethod
    def _handle_interface_header(cls, line: str, state: _ParseState) -> None:
        """Process an interface header line."""
        pattern = _CLASSIC_INTERFACE if state.classic else _INTERFACE_PATTERN
        intf_match = pattern.match(line)
        if not intf_match:
            if state.classic and state.current_instance is not None:
                raise ValueError(line)
            return

        if state.current_instance is None:
            raise ValueError("Interface before IS-IS instance heading")

        cls._save_topology(state)

        iface = canonical_interface_name(
            intf_match.group("interface"), os=OS.CISCO_IOSXR
        )
        raw_state = intf_match.group("state")
        reason = intf_match.group("reason")

        state_str = f"{raw_state} ({reason})" if reason else raw_state

        if state.classic:
            check_new(state.instances[state.current_instance], iface, line)
        state.family = None
        state.current_interface = IsisInterfaceEntry(state=state_str)
        state.instances[state.current_instance][iface] = state.current_interface
        state.topology_name = None
        state.topology = None
        state.current_level = None
        state.in_clns_section = False

    @classmethod
    def _handle_topology_line(cls, line: str, state: _ParseState) -> bool:
        """Parse a line within a topology section. Returns True if consumed."""
        stripped = line.strip()
        topo = state.topology
        assert topo is not None  # noqa: S101  # nosec B101

        if state.classic and not _SECTION_BOUNDARY.match(line):
            _classic_topology(stripped, topo)
            return True

        if stripped.startswith("Adjacency Formation:"):
            topo["adjacency_formation"] = stripped.split(":", 1)[1].strip()
            return True

        if stripped.startswith("Prefix Advertisement:"):
            topo["prefix_advertisement"] = stripped.split(":", 1)[1].strip()
            return True

        metric_match = _METRIC_PATTERN.match(line)
        if metric_match:
            topo["metric_l1"] = int(metric_match.group("l1"))
            topo["metric_l2"] = int(metric_match.group("l2"))
            return True

        weight_match = _WEIGHT_PATTERN.match(line)
        if weight_match:
            topo["weight_l1"] = int(weight_match.group("l1"))
            topo["weight_l2"] = int(weight_match.group("l2"))
            return True

        ldp_match = _LDP_SYNC_PATTERN.match(line)
        if ldp_match:
            topo["ldp_sync_l1"] = ldp_match.group("l1")
            topo["ldp_sync_l2"] = ldp_match.group("l2")
            return True

        frr_match = _FRR_PATTERN.match(line)
        if frr_match:
            topo["frr_l1"] = frr_match.group("l1")
            topo["frr_l2"] = frr_match.group("l2")
            return True

        # Section boundary exits topology
        if _SECTION_BOUNDARY.match(line) and not _DEEP_INDENT.match(line):
            cls._save_topology(state)
            state.topology_name = None
            state.topology = None
            return False  # Let caller process this line

        return True

    @classmethod
    def _handle_level_line(cls, line: str, state: _ParseState) -> bool:
        """Parse a line within a Level section. Returns True if consumed."""
        intf = state.current_interface
        assert intf is not None  # noqa: S101  # nosec B101
        lvl = state.current_level
        assert lvl is not None  # noqa: S101  # nosec B101

        if state.classic and not _SECTION_BOUNDARY.match(line):
            _classic_level(line.strip(), intf, lvl)
            return True
        adj_match = _ADJ_COUNT_PATTERN.match(line)
        if adj_match:
            count = int(adj_match.group("count"))
            key = f"level{lvl}_adjacency_count"
            intf[key] = count  # ty: ignore[non-literal-typed-dict-key]
            return True

        hello_int_match = _HELLO_INTERVAL_PATTERN.match(line)
        if hello_int_match:
            interval = hello_int_match.group("interval").strip()
            key = f"level{lvl}_hello_interval"
            intf[key] = interval  # ty: ignore[non-literal-typed-dict-key]
            return True

        hello_mult_match = _HELLO_MULTIPLIER_PATTERN.match(line)
        if hello_mult_match:
            mult = int(hello_mult_match.group("multiplier"))
            key = f"level{lvl}_hello_multiplier"
            intf[key] = mult  # ty: ignore[non-literal-typed-dict-key]
            return True

        # Section boundary exits level
        if _SECTION_BOUNDARY.match(line) and not _DEEP_INDENT.match(line):
            state.current_level = None
            return False

        return True

    @classmethod
    def _handle_clns_and_sections(cls, line: str, state: _ParseState) -> bool:
        """Handle CLNS I/O, Level, and topology entry. Returns True if consumed."""
        stripped = line.strip()
        intf = state.current_interface
        assert intf is not None  # noqa: S101  # nosec B101

        # Topology header
        topo_match = _TOPOLOGY_PATTERN.match(line)
        if topo_match:
            cls._save_topology(state)
            state.current_level = None
            state.in_clns_section = False
            topo_name = topo_match.group("topology")
            state.topology_name = topo_name
            state.topology = _topology_state(line, topo_match["state"], state.classic)
            return True

        # Level header
        level_match = _LEVEL_PATTERN.match(line)
        if level_match:
            state.current_level = int(level_match.group("level"))
            state.in_clns_section = False
            return True

        # CLNS I/O section header
        if stripped == "CLNS I/O":
            state.in_clns_section = True
            state.current_level = None
            return True

        # CLNS I/O content
        if state.in_clns_section:
            return cls._handle_clns_content(line, stripped, state)

        return False

    @classmethod
    def _handle_clns_content(cls, line: str, stripped: str, state: _ParseState) -> bool:
        """Parse CLNS I/O section content. Returns True if consumed."""
        intf = state.current_interface
        assert intf is not None  # noqa: S101  # nosec B101

        if state.classic and not _SECTION_BOUNDARY.match(line):
            _classic_clns(stripped, intf)
            return True
        if stripped.startswith("Protocol State:"):
            intf["clns_protocol_state"] = stripped.split(":", 1)[1].strip()
            return True
        if stripped.startswith("MTU:"):
            mtu = stripped.split(":", 1)[1].strip()
            if not mtu:
                raise ValueError(line)
            _set_mtu(intf, mtu)
            return True
        if stripped.startswith("SNPA:"):
            intf["clns_snpa"] = stripped.split(":", 1)[1].strip()
            return True

        # Section boundary exits CLNS
        if _SECTION_BOUNDARY.match(line) and not _DEEP_INDENT.match(line):
            state.in_clns_section = False
            return False

        return True

    # Mapping from field prefix to (key, converter).
    # str = store as-is; int = convert to integer.
    _STR_FIELDS: ClassVar[list[tuple[str, str]]] = [
        ("Adjacency Formation:", "adjacency_formation"),
        ("Prefix Advertisement:", "prefix_advertisement"),
        ("IPv4 BFD:", "ipv4_bfd"),
        ("IPv6 BFD:", "ipv6_bfd"),
        ("Media Type:", "media_type"),
    ]
    _INT_FIELDS: ClassVar[list[tuple[str, str]]] = [
        ("BFD Min Interval:", "bfd_min_interval"),
        ("BFD Multiplier:", "bfd_multiplier"),
        ("Bandwidth:", "bandwidth"),
        ("Circuit Number:", "circuit_number"),
        ("Extended Circuit Number:", "extended_circuit_number"),
    ]

    @classmethod
    def _handle_interface_field(cls, line: str, state: _ParseState) -> None:
        """Parse top-level interface fields."""
        stripped = line.strip()
        intf = state.current_interface
        assert intf is not None  # noqa: S101  # nosec B101

        if state.classic:
            _classic_field(stripped, state, intf)
            return

        for prefix, key in cls._STR_FIELDS:
            if stripped.startswith(prefix):
                intf[key] = stripped.split(":", 1)[1].strip()  # ty: ignore[non-literal-typed-dict-key]
                return

        for prefix, key in cls._INT_FIELDS:
            if stripped.startswith(prefix):
                intf[key] = int(stripped.split(":", 1)[1].strip())  # ty: ignore[non-literal-typed-dict-key]
                return

        ct_match = _CIRCUIT_TYPE_PATTERN.match(line)
        if ct_match:
            intf["circuit_type"] = ct_match.group("type")
            configured = ct_match.group("configured")
            if configured:
                intf["circuit_type_configured"] = configured

    @classmethod
    def _save_topology(cls, state: _ParseState) -> None:
        """Save a completed topology entry into the interface dict."""
        intf = state.current_interface
        topo_name = state.topology_name
        topo = state.topology
        if intf is None or topo_name is None or topo is None:
            return
        if "topologies" not in intf:
            intf["topologies"] = {}
        if state.classic:
            check_new(intf["topologies"], topo_name, f"{topo_name} Topology")
        intf["topologies"][topo_name] = topo
