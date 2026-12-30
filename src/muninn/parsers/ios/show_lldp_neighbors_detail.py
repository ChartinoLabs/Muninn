"""Parser for 'show lldp neighbors detail' command on IOS/IOS-XE."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    Any,
    ClassVar,
    Literal,
    NotRequired,
    TypedDict,
    cast,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios._lldp_common import normalize_remote_port
from muninn.parsers.iosxe._columns import NUMBER
from muninn.patterns import (
    INTERFACE_ARGUMENT,
    MAC_ADDRESS,
    SEPARATOR_DASH_RE,
)
from muninn.registry import register
from muninn.schema import NeighborAddress, PortId, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.ios.show_lldp_neighbors_detail import (
        ShowLldpNeighborsDetailResultWithNulls,
    )

_NOT_ADVERTISED = "- not advertised"


OptionalStrField = Literal[
    "port_description",
    "system_name",
    "system_description",
    "system_capabilities",
    "enabled_capabilities",
]


# Key prefixes that may have "- not advertised" appended
_OPTIONAL_FIELD_PREFIXES = (
    "Port Description",
    "System Name",
    "System Capabilities",
    "Enabled Capabilities",
    "Management Addresses",
    "Physical media capabilities",
    "Media Attachment Unit type",
    "Vlan ID",
)


ApplicationName = Annotated[
    str,
    SchemaDoc(
        "LLDP-MED application name in lowercase with underscores in place of spaces."
    ),
]
PowerField = Annotated[
    str, SchemaDoc("Power via MDI field, such as `device_type` or `requested_mw`.")
]
InterfaceOrPort = Annotated[
    str,
    SchemaDoc("Local interface name or, if absent, the neighbor's port ID."),
]
ChassisId = Annotated[
    str, SchemaDoc("Neighbor chassis ID or peer source MAC when the ID is absent.")
]


class LldpMedInventory(TypedDict):
    """LLDP-MED inventory TLVs; ``-`` placeholder values are omitted.

    ``Asset id`` is only recognised as the ``-`` placeholder; any real value
    raises ``ValueError`` until a fixture shows one.
    """

    hardware_revision: NotRequired[str]
    firmware_revision: NotRequired[str]
    software_revision: NotRequired[str]
    serial_number: NotRequired[str]
    manufacturer: NotRequired[str]
    model: NotRequired[str]


class LldpMedNetworkPolicy(TypedDict):
    """A single LLDP-MED network policy (e.g. Voice)."""

    vlan: NotRequired[int | Literal["data"]]
    tagging: str
    layer2_priority: NotRequired[int]
    dscp: NotRequired[int]


class LldpMedPower(TypedDict):
    """LLDP-MED extended power-via-MDI requirements."""

    device_type: str
    source: str
    priority: str
    wattage: float


class LldpMedInfo(TypedDict):
    """LLDP-MED block; sections printed as ``- not advertised`` are omitted."""

    capabilities: list[str]
    device_type: str
    inventory: NotRequired[LldpMedInventory]
    network_policies: NotRequired[dict[ApplicationName, LldpMedNetworkPolicy]]
    power: NotRequired[LldpMedPower]


class LldpNeighborDetailEntry(TypedDict):
    """Schema for a single LLDP neighbor detail entry."""

    chassis_id: NotRequired[str]
    port_id: str
    port_description: NotRequired[str]
    system_name: NotRequired[str]
    system_description: NotRequired[str]
    time_remaining: int
    system_capabilities: NotRequired[str]
    enabled_capabilities: NotRequired[str]
    management_addresses: NotRequired[list[str]]
    auto_negotiation_supported: NotRequired[bool]
    auto_negotiation_enabled: NotRequired[bool]
    physical_media_capabilities: NotRequired[list[str]]
    media_attachment_unit_type: NotRequired[int]
    vlan_id: NotRequired[int]
    peer_source_mac: NotRequired[str]
    age_seconds: NotRequired[int]
    time_since_last_update_seconds: NotRequired[int]
    management_oids: NotRequired[dict[NeighborAddress, str]]
    power_via_mdi: NotRequired[dict[PowerField, str | int]]
    med: NotRequired[LldpMedInfo]


class ShowLldpNeighborsDetailResult(TypedDict):
    """Schema for 'show lldp neighbors detail' parsed output."""

    neighbors: dict[
        InterfaceOrPort, dict[ChassisId, dict[PortId, LldpNeighborDetailEntry]]
    ]
    total_entries: NotRequired[int]


_MED_HDR_RE = re.compile(r"^MED Information:$")
_MED_SKIP_RE = re.compile(
    r"^(?:MED Codes:|\([A-Z]{2}\) .*|Asset id: -|"
    r"(?:Inventory information|Network Policies|Power requirements|Location)"
    r" - not advertised)$"
)
_MED_INVENTORY_RE = re.compile(
    r"^(?P<k>H/W revision|F/W revision|S/W revision|Serial number|"
    r"Manufacturer|Model):\s*(?P<v>.*)$"
)
_MED_INVENTORY_KEYS = {
    "H/W revision": "hardware_revision",
    "F/W revision": "firmware_revision",
    "S/W revision": "software_revision",
    "Serial number": "serial_number",
    "Manufacturer": "manufacturer",
    "Model": "model",
}
_MED_CAPS_RE = re.compile(r"^Capabilities:(?:\s+(?P<v>.+))?$")
_MED_DEVICE_TYPE_RE = re.compile(r"^Device type:\s+(?P<v>.+)$")
_MED_POLICY_RE = re.compile(
    rf"^Network Policy\((?P<app>[^)]+)\): VLAN (?P<vlan>{NUMBER}|data), "
    r"(?P<tagging>[^,]+), "
    rf"Layer-2 priority: (?P<l2>{NUMBER}), DSCP: (?P<dscp>{NUMBER})$"
)
_MED_POWER_RE = re.compile(
    r"^(?P<type>\S+) device, Power source: (?P<source>[^,]+), "
    r"Power Priority: (?P<priority>[^,]+), Wattage: (?P<wattage>\d+\.\d+)$"
)


def _med_block_lines(lines: list[str], start: int) -> tuple[list[str], int]:
    """Return stripped non-blank indented MED lines and the next index."""
    items: list[str] = []
    idx = start
    while idx < len(lines) and (not lines[idx].strip() or lines[idx][:1] in " \t"):
        if stripped := lines[idx].strip():
            items.append(stripped)
        idx += 1
    return items, idx


def _network_policy(match: re.Match[str]) -> LldpMedNetworkPolicy:
    policy = LldpMedNetworkPolicy(tagging=match["tagging"])
    if match["vlan"] == "data":
        policy["vlan"] = "data"
    elif match["vlan"].isdecimal():
        policy["vlan"] = int(match["vlan"])
    if match["l2"].isdecimal():
        policy["layer2_priority"] = int(match["l2"])
    if match["dscp"].isdecimal():
        policy["dscp"] = int(match["dscp"])
    return policy


def _extended_policy(policy: LldpMedNetworkPolicy) -> bool:
    """Numeric policies retain the released parser's duplicate handling."""
    return (
        not isinstance(policy.get("vlan"), int)
        or "layer2_priority" not in policy
        or "dscp" not in policy
    )


def _apply_med_line(
    line: str,
    med: dict[str, Any],
    inventory: dict[str, str],
    policies: dict[str, LldpMedNetworkPolicy],
) -> None:
    """Store one MED line into the accumulators; raise on unrecognised lines."""
    if _MED_SKIP_RE.match(line):
        return
    if m := _MED_INVENTORY_RE.match(line):
        if m.group("v") != "-":
            inventory[_MED_INVENTORY_KEYS[m.group("k")]] = m.group("v")
    elif m := _MED_CAPS_RE.match(line):
        med["capabilities"] = m.group("v").split(", ") if m.group("v") else []
    elif m := _MED_DEVICE_TYPE_RE.match(line):
        med["device_type"] = m.group("v")
    elif m := _MED_POLICY_RE.match(line):
        app = m.group("app").lower().replace(" ", "_")
        policy = _network_policy(m)
        if app in policies and (
            _extended_policy(policy) or _extended_policy(policies[app])
        ):
            raise ValueError(f"Duplicate LLDP-MED network policy: {line}")
        policies[app] = policy
    elif m := _MED_POWER_RE.match(line):
        med["power"] = {
            "device_type": m.group("type"),
            "source": m.group("source"),
            "priority": m.group("priority"),
            "wattage": float(m.group("wattage")),
        }
    else:
        msg = f"Unrecognised line in LLDP-MED block: {line!r}"
        raise ValueError(msg)


def _parse_med(lines: list[str], start: int) -> tuple[LldpMedInfo, int]:
    """Parse the LLDP-MED block following ``MED Information:``.

    Returns:
        Tuple of (med_info, index_of_next_unprocessed).

    Raises:
        ValueError: On an unrecognised line or missing capabilities/device type.
    """
    med_lines, next_idx = _med_block_lines(lines, start)
    med: dict[str, Any] = {}
    inventory: dict[str, str] = {}
    policies: dict[str, LldpMedNetworkPolicy] = {}
    for line in med_lines:
        _apply_med_line(line, med, inventory, policies)
    if "capabilities" not in med or "device_type" not in med:
        msg = "LLDP-MED block missing Capabilities or Device type"
        raise ValueError(msg)
    result: LldpMedInfo = {
        "capabilities": med["capabilities"],
        "device_type": med["device_type"],
    }
    if inventory:
        result["inventory"] = cast(LldpMedInventory, inventory)
    if policies:
        result["network_policies"] = policies
    if "power" in med:
        result["power"] = med["power"]
    return result, next_idx


def _is_not_advertised(line: str) -> bool:
    """Check if a line indicates a field is not advertised."""
    return _NOT_ADVERTISED in line


def _outer_neighbor_key(local_intf: str | None, port_id_raw: str) -> str:
    """Top-level key: canonical local interface, or port id when local is absent."""
    if local_intf is not None:
        return canonical_interface_name(local_intf, os=OS.CISCO_IOS)
    return normalize_remote_port(port_id_raw)


def _build_entry(
    fields: dict[str, str | int | list[str] | None],
) -> LldpNeighborDetailEntry | None:
    """Build a typed entry dict from parsed fields.

    Returns None if required fields are missing.
    """
    chassis_id = fields.get("chassis_id")
    port_id = fields.get("port_id")
    time_remaining = fields.get("time_remaining")

    if port_id is None or time_remaining is None:
        return None

    entry: LldpNeighborDetailEntry = {
        "port_id": normalize_remote_port(str(port_id)),
        "time_remaining": int(str(time_remaining)),
    }

    if chassis_id is not None:
        entry["chassis_id"] = str(chassis_id)

    _optional_str_fields: tuple[OptionalStrField, ...] = (
        "port_description",
        "system_name",
        "system_description",
        "system_capabilities",
        "enabled_capabilities",
    )
    for key in _optional_str_fields:
        val = fields.get(key)
        if val is not None:
            entry[key] = normalize_remote_port(str(val))

    mgmt = fields.get("management_addresses")
    if mgmt:
        entry["management_addresses"] = cast(list[str], mgmt)

    peer_mac = fields.get("peer_source_mac")
    if isinstance(peer_mac, str):
        entry["peer_source_mac"] = peer_mac
    _add_link_fields(entry, fields)
    return entry


def _add_link_fields(
    entry: LldpNeighborDetailEntry,
    fields: dict[str, str | int | list[str] | None],
) -> None:
    """Copy the 802.3 link-layer fields (autoneg, media, MAU, VLAN) into entry."""
    autoneg = fields.get("auto_negotiation")
    if isinstance(autoneg, str):
        supported = autoneg == "supported, enabled"
        entry["auto_negotiation_supported"] = supported
        if supported:
            entry["auto_negotiation_enabled"] = True
    media = fields.get("physical_media_capabilities")
    if media:
        entry["physical_media_capabilities"] = cast(list[str], media)
    for key in (
        "media_attachment_unit_type",
        "vlan_id",
        "age_seconds",
        "time_since_last_update_seconds",
    ):
        val = fields.get(key)
        if isinstance(val, int):
            entry[key] = val


@register(OS.CISCO_IOSXE, "show lldp entry *")
@register(
    OS.CISCO_IOSXE,
    r"show lldp entry (?P<entry>[^\s|]+)",
    doc_template="show lldp entry <entry>",
)
@register(
    OS.CISCO_IOS, rf"show lldp neighbors (?P<interface>{INTERFACE_ARGUMENT}) detail"
)
@register(
    OS.CISCO_IOSXE,
    r"show lldp neighbors (?P<interface>[A-Za-z][A-Za-z-]* ?\d\S*) detail",
    doc_template="show lldp neighbors <interface> detail",
)
@register(OS.CISCO_IOS, "show lldp neighbors detail")
@register(OS.CISCO_IOSXE, "show lldp neighbors detail")
class ShowLldpNeighborsDetailParser(
    BaseParser[ShowLldpNeighborsDetailResult, "ShowLldpNeighborsDetailResultWithNulls"],
):
    """Parser for 'show lldp neighbors detail' command on IOS/IOS-XE.

    Parses detailed LLDP neighbor information including system name,
    description, capabilities, management addresses and the 802.3 link
    fields (auto-negotiation, physical media, MAU type, VLAN ID), plus the
    LLDP-MED block under ``med``.

    The peer source MAC identifies a neighbor when its chassis ID is absent.
    Output ``neighbors`` is nested as ``outer key -> chassis id -> port id``,
    where the outer key is the canonical local interface when ``Local Intf``
    is present, otherwise the remote port id (canonicalized when it looks
    like an interface name).
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP})

    _SEPARATOR = SEPARATOR_DASH_RE
    _LOCAL_INTF = re.compile(r"^Local Intf:\s+(?P<v>\S+)")
    _CHASSIS_ID = re.compile(r"^Chassis id:\s+(?P<v>.+)$")
    _PORT_ID = re.compile(r"^Port id:\s+(?P<v>.+)$")
    _PORT_DESC = re.compile(r"^Port Description:\s+(?P<v>.+)$")
    _SYS_NAME = re.compile(r"^System Name:\s+(?P<v>.+)$")
    _SYS_DESC_HDR = re.compile(r"^System Description:\s*$")
    _SYS_DESC_NA = re.compile(
        r"^System Description " + re.escape(_NOT_ADVERTISED) + r"$",
    )
    _TIME_REM = re.compile(
        r"^Time remaining:\s+(?P<v>\d+)\s+seconds",
    )
    _SYS_CAP = re.compile(r"^System Capabilities:\s+(?P<v>.+)$")
    _ENA_CAP = re.compile(r"^Enabled Capabilities:\s+(?P<v>.+)$")
    _MGMT_HDR = re.compile(r"^Management Addresses:\s*$")
    _MGMT_IP = re.compile(r"^\s+(?:IP|IPV6):\s+(?P<v>\S+)")
    _AUTONEG = re.compile(
        # Only the two forms seen in real output ("supported, disabled" unconfirmed).
        r"^Auto Negotiation - (?P<v>not supported|supported, enabled)$",
    )
    _MEDIA_HDR = re.compile(r"^Physical media capabilities:\s*$")
    _MAU = re.compile(r"^Media Attachment Unit type:\s+(?P<v>\d+)$")
    _VLAN = re.compile(r"^Vlan ID:\s+(?P<v>\d+)$")
    _PEER_MAC = re.compile(rf"^Peer Source MAC:\s+(?P<v>{MAC_ADDRESS})$")
    _AGE = re.compile(r"^Age: (?P<v>\d+) seconds$")
    _LAST_UPDATE = re.compile(r"^Time since last update: (?P<v>\d+) seconds$")
    _TOTAL = re.compile(
        r"^Total entries displayed:\s*(?P<total>\d+)",
        re.I,
    )

    @classmethod
    def _collect_sys_description(
        cls,
        lines: list[str],
        start: int,
    ) -> tuple[str | None, int]:
        """Collect multi-line system description.

        Args:
            lines: All block lines.
            start: Index of first line after the header.

        Returns:
            Tuple of (description_text, index_of_next_unprocessed).
        """
        desc_parts: list[str] = []
        idx = start
        while idx < len(lines):
            stripped = lines[idx].strip()
            if cls._TIME_REM.match(stripped):
                break
            desc_parts.append(stripped)
            idx += 1
        text = "\n".join(desc_parts).strip() or None
        return text, idx

    @classmethod
    def _collect_mgmt_addresses(
        cls, lines: list[str], start: int, oids: dict[str, str], *, data_vlan: bool
    ) -> tuple[list[str], int]:
        """Associate each management OID with its preceding address."""
        addrs: list[str] = []
        idx = start
        while idx < len(lines):
            raw = lines[idx]
            if m := cls._MGMT_IP.match(raw):
                addrs.append(m.group("v"))
            elif not raw.startswith(("    ", "\t")):
                break
            elif raw.strip() == "OID:" and addrs and idx + 1 < len(lines):
                oid = lines[idx + 1].strip()
                if re.fullmatch(r"(?:\d+\.)+", oid):
                    oids[addrs[-1]] = oid
                    idx += 1
            elif data_vlan and raw.strip():
                raise ValueError(f"Invalid LLDP management address: {raw}")
            idx += 1
        return addrs, idx

    @classmethod
    def _collect_power(
        cls, lines: list[str], start: int
    ) -> tuple[dict[str, str | int], int]:
        """Parse power via MDI attributes."""
        items, idx = cls._collect_indented(lines, start)
        power: dict[str, str | int] = {}
        for item in items:
            label, _, value = item.partition(": ")
            key = label.removeprefix("Power ").lower().replace(" ", "_")
            if key in {"requested", "allocated"} and re.fullmatch(r"\d+ mW", value):
                power[f"{key}_mw"] = int(value.removesuffix(" mW"))
            elif (
                key in {"pair", "class", "device_type", "source", "priority"} and value
            ):
                power[key] = value
        return power, idx

    @classmethod
    def _collect_indented(
        cls,
        lines: list[str],
        start: int,
    ) -> tuple[list[str], int]:
        """Collect stripped indented lines following a header."""
        items: list[str] = []
        idx = start
        while idx < len(lines) and lines[idx][:1] in (" ", "\t"):
            if stripped := lines[idx].strip():
                items.append(stripped)
            idx += 1
        return items, idx

    @classmethod
    def _parse_link_fields(
        cls,
        stripped: str,
        fields: dict[str, str | int | list[str] | None],
    ) -> bool:
        """Match autoneg / MAU type / VLAN ID lines. Returns True if consumed."""
        if m := cls._AUTONEG.match(stripped):
            fields["auto_negotiation"] = m.group("v")
            return True
        for pattern, key in (
            (cls._MAU, "media_attachment_unit_type"),
            (cls._VLAN, "vlan_id"),
            (cls._AGE, "age_seconds"),
            (cls._LAST_UPDATE, "time_since_last_update_seconds"),
        ):
            if m := pattern.match(stripped):
                fields[key] = int(m.group("v"))
                return True
        return False

    @classmethod
    def _parse_simple_fields(
        cls,
        stripped: str,
        fields: dict[str, str | int | list[str] | None],
    ) -> bool:
        """Try to match simple single-line fields.

        Returns True if the line was consumed.
        """
        simple_patterns = (
            (cls._PEER_MAC, "peer_source_mac"),
            (cls._LOCAL_INTF, "local_intf"),
            (cls._CHASSIS_ID, "chassis_id"),
            (cls._PORT_ID, "port_id"),
            (cls._PORT_DESC, "port_description"),
            (cls._SYS_NAME, "system_name"),
            (cls._SYS_CAP, "system_capabilities"),
            (cls._ENA_CAP, "enabled_capabilities"),
        )
        for pattern, key in simple_patterns:
            m = pattern.match(stripped)
            if m:
                fields[key] = m.group("v").strip()
                return True
        return False

    @classmethod
    def _is_skippable(cls, stripped: str) -> bool:
        """Return True if the line should be skipped entirely."""
        if not stripped:
            return True
        if cls._SYS_DESC_NA.match(stripped):
            return True
        return any(
            stripped.startswith(p) and _is_not_advertised(stripped)
            for p in _OPTIONAL_FIELD_PREFIXES
        )

    @classmethod
    def _parse_block_line(
        cls,
        lines: list[str],
        idx: int,
        fields: dict[str, str | int | list[str] | None],
        *,
        data_vlan: bool,
    ) -> int:
        """Advance one line in a neighbor block. Returns the next line index."""
        stripped = lines[idx].strip()

        if cls._is_skippable(stripped):
            return idx + 1

        if cls._parse_simple_fields(stripped, fields) or cls._parse_link_fields(
            stripped, fields
        ):
            return idx + 1

        if cls._MEDIA_HDR.match(stripped):
            media, next_idx = cls._collect_indented(lines, idx + 1)
            fields["physical_media_capabilities"] = media
            return next_idx

        m = cls._TIME_REM.match(stripped)
        if m:
            fields["time_remaining"] = int(m.group("v"))
            return idx + 1

        if cls._SYS_DESC_HDR.match(stripped):
            desc, next_idx = cls._collect_sys_description(lines, idx + 1)
            fields["system_description"] = desc
            return next_idx

        if (
            data_vlan
            and not cls._TOTAL.match(stripped)
            and not re.fullmatch(r"\S+[#>]", stripped)
        ):
            raise ValueError(f"Invalid LLDP neighbor field: {stripped}")
        return idx + 1

    @classmethod
    def _parse_block(
        cls,
        lines: list[str],
    ) -> tuple[str | None, str | None, LldpNeighborDetailEntry | None]:
        """Parse a single neighbor block.

        Args:
            lines: Lines belonging to one neighbor block.

        Returns:
            Tuple of (local_interface, port_id_raw, entry) or (None, None, None).
        """
        fields: dict[str, str | int | list[str] | None] = {}
        med: LldpMedInfo | None = None
        power: dict[str, str | int] = {}
        oids: dict[str, str] = {}
        idx = 0
        data_vlan = any(
            (policy := _MED_POLICY_RE.match(line.strip())) and policy["vlan"] == "data"
            for line in lines
        )

        while idx < len(lines):
            stripped = lines[idx].strip()
            if cls._MGMT_HDR.match(stripped):
                addrs, idx = cls._collect_mgmt_addresses(
                    lines, idx + 1, oids, data_vlan=data_vlan
                )
                if addrs:
                    fields["management_addresses"] = addrs
                continue
            if stripped in {"Power via MDI:", "PoE+ Power-via-MDI TLV:"}:
                power, idx = cls._collect_power(lines, idx + 1)
                continue
            if _MED_HDR_RE.match(stripped):
                med, idx = _parse_med(lines, idx + 1)
                continue
            idx = cls._parse_block_line(lines, idx, fields, data_vlan=data_vlan)

        port_id_raw = fields.get("port_id")
        local_intf = fields.pop("local_intf", None)
        entry = _build_entry(fields)
        if entry is None:
            return None, None, None
        if oids:
            entry["management_oids"] = oids
        if power:
            entry["power_via_mdi"] = power
        if med is not None:
            entry["med"] = med
        pid = str(port_id_raw) if port_id_raw is not None else None
        return (
            str(local_intf) if local_intf else None,
            pid,
            entry,
        )

    @classmethod
    def _split_blocks(
        cls,
        output: str,
    ) -> tuple[list[list[str]], int | None]:
        """Split output into neighbor blocks and extract total.

        Returns:
            Tuple of (blocks, total_entries).
        """
        blocks: list[list[str]] = []
        current: list[str] = []
        total_entries: int | None = None

        for line in output.splitlines():
            stripped = line.strip()

            m = cls._TOTAL.match(stripped)
            if m:
                total_entries = int(m.group("total"))

            if cls._SEPARATOR.match(stripped):
                if current:
                    blocks.append(current)
                    current = []
                continue
            current.append(line)

        # Handle trailing block with actual neighbor data
        if current and any(
            s.strip() and not cls._TOTAL.match(s.strip()) for s in current
        ):
            blocks.append(current)

        return blocks, total_entries

    @classmethod
    def parse(
        cls,
        output: str,
    ) -> ShowLldpNeighborsDetailResult:
        """Parse 'show lldp neighbors detail' output on IOS.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed LLDP neighbor details nested as
            ``local interface (or port) → chassis id → port id → entry``.

        Raises:
            ValueError: If no neighbors found in output.
        """
        blocks, total_entries = cls._split_blocks(output)
        neighbors: dict[str, dict[str, dict[str, LldpNeighborDetailEntry]]] = {}

        for block in blocks:
            local_intf, port_id_raw, entry = cls._parse_block(block)
            if entry is None or not port_id_raw:
                continue
            outer = _outer_neighbor_key(local_intf, port_id_raw)
            chassis = entry.get("chassis_id") or entry.get("peer_source_mac")
            if not chassis:
                continue
            port = entry["port_id"]
            ports = neighbors.setdefault(outer, {}).setdefault(chassis, {})
            if port in ports and any(
                _extended_policy(policy)
                for neighbor in (entry, ports[port])
                for policy in neighbor.get("med", {})
                .get("network_policies", {})
                .values()
            ):
                raise ValueError(f"Duplicate LLDP port: {outer} {chassis} {port}")
            ports[port] = entry

        if not neighbors:
            msg = "No LLDP neighbor details found in output"
            raise ValueError(msg)

        result: ShowLldpNeighborsDetailResult = {
            "neighbors": neighbors,
        }
        if total_entries is not None:
            result["total_entries"] = total_entries

        return result
