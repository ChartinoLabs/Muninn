"""Parser for 'show interfaces switchport' command on Cisco IOS and IOS-XE."""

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
from muninn.parsers.iosxe._columns import is_unset
from muninn.parsers.iosxe._command_output import command_body
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.ios.show_interfaces_switchport import (
        ShowInterfacesSwitchportResultWithNulls,
        SwitchportEntryWithNulls,
    )

PrivateVlanSetting = Annotated[
    str,
    SchemaDoc("Administrative private VLAN setting, such as `trunk_encapsulation`."),
]

# ---------------------------------------------------------------------------
# TypedDict schemas
# ---------------------------------------------------------------------------


class SwitchportEntry(TypedDict):
    """Schema for a single interface switchport entry."""

    switchport: NotRequired[str]
    administrative_mode: NotRequired[str]
    operational_mode: NotRequired[str]
    operational_mode_bundle: NotRequired[str]
    administrative_trunking_encapsulation: NotRequired[str]
    operational_trunking_encapsulation: NotRequired[str]
    administrative_dot1q_ethertype: NotRequired[str]
    operational_dot1q_ethertype: NotRequired[str]
    negotiation_of_trunking: NotRequired[str]
    access_vlan: NotRequired[int]
    access_vlan_name: NotRequired[str]
    trunk_native_vlan: NotRequired[int]
    trunk_native_vlan_name: NotRequired[str]
    administrative_native_vlan_tagging: NotRequired[str]
    operational_native_vlan_tagging: NotRequired[str]
    voice_vlan: NotRequired[int | Literal["dot1p"]]
    voice_vlan_name: NotRequired[str]
    trunk_vlans_allowed: NotRequired[str]
    pruning_vlans_enabled: NotRequired[str]
    capture_mode: NotRequired[str]
    capture_vlans_allowed: NotRequired[str]
    protected: NotRequired[str]
    unknown_unicast_blocked: NotRequired[str]
    unknown_multicast_blocked: NotRequired[str]
    appliance_trust: NotRequired[str]
    operational_private_vlan: NotRequired[str]
    admin_private_vlan: NotRequired[dict[PrivateVlanSetting, str]]


class ShowInterfacesSwitchportResult(TypedDict):
    """Schema for 'show interfaces switchport' parsed output."""

    interfaces: dict[InterfaceName, SwitchportEntry]


# ---------------------------------------------------------------------------
# Compiled regex patterns
# ---------------------------------------------------------------------------

# Interface name header, e.g. "Name: Gi1/0/1"
_NAME_RE = re.compile(r"^Name:\s+(\S+)\s*$")

# Key-value line: label, colon, value (no leading whitespace on IOS)
_KV_RE = re.compile(r"^([A-Za-z][A-Za-z0-9 \-/]+?)\s*:\s*(.*?)\s*$")

# Continuation of a wrapped value: indented, non-blank, e.g.
# "     470,480,490" (wrapped VLAN list) or "  10 (VLAN0010) 100 (VLAN0100)"
_CONTINUATION_RE = re.compile(r"^\s+(\S.*?)\s*$")

# Capture Mode flag line, e.g. "Capture Mode Disabled" (no colon)
_CAPTURE_MODE_RE = re.compile(r"^Capture Mode\s+(Enabled|Disabled)\s*$")

# VLAN field with name, e.g. "1 (default)" or "21 (Corp-10-225-207-0)"
_VLAN_WITH_NAME_RE = re.compile(r"^(\d+)\s+\((.+)\)$")

# Operational Mode with bundle suffix, e.g.
# "trunk (member of bundle Po1)" or "static access (member of bundle Po10)"
_OP_MODE_BUNDLE_RE = re.compile(r"^(.*?)\s+\(member of bundle (\S+)\)\s*$")


# ---------------------------------------------------------------------------
# Field mapping
# ---------------------------------------------------------------------------

# Maps normalized (lowercased) raw CLI labels to internal field keys.
# Internal keys prefixed with "_" need further parsing (e.g. VLAN id+name).
_FIELD_LABEL_MAP: dict[str, str] = {
    "switchport": "switchport",
    "administrative mode": "administrative_mode",
    "operational mode": "_operational_mode",
    "administrative trunking encapsulation": "administrative_trunking_encapsulation",
    "operational trunking encapsulation": "operational_trunking_encapsulation",
    "administrative dot1q ethertype": "administrative_dot1q_ethertype",
    "operational dot1q ethertype": "operational_dot1q_ethertype",
    "negotiation of trunking": "negotiation_of_trunking",
    "access mode vlan": "_access_vlan",
    "trunking native mode vlan": "_trunk_native_vlan",
    "administrative native vlan tagging": "administrative_native_vlan_tagging",
    "operational native vlan tagging": "operational_native_vlan_tagging",
    "voice vlan": "_voice_vlan",
    "trunking vlans enabled": "trunk_vlans_allowed",
    "pruning vlans enabled": "pruning_vlans_enabled",
    "capture vlans allowed": "capture_vlans_allowed",
    "protected": "protected",
    "unknown unicast blocked": "unknown_unicast_blocked",
    "unknown multicast blocked": "unknown_multicast_blocked",
    "appliance trust": "appliance_trust",
    "operational private-vlan": "operational_private_vlan",
}

# Administrative private-vlan sub-labels mapped into admin_private_vlan dict
_ADMIN_PV_PREFIX = "administrative private-vlan"

_ADMIN_PV_MAP: dict[str, str] = {
    "administrative private-vlan host-association": "host_association",
    "administrative private-vlan mapping": "mapping",
    "administrative private-vlan trunk native vlan": "trunk_native_vlan",
    "administrative private-vlan trunk native vlan tagging": (
        "trunk_native_vlan_tagging"
    ),
    "administrative private-vlan trunk encapsulation": "trunk_encapsulation",
    "administrative private-vlan trunk normal vlans": "trunk_normal_vlans",
    "administrative private-vlan trunk associations": "trunk_associations",
    "administrative private-vlan trunk mappings": "trunk_mappings",
}

# Optional string fields written only when present and not a placeholder
_OPTIONAL_STR_FIELDS: tuple[str, ...] = (
    "administrative_mode",
    "administrative_trunking_encapsulation",
    "operational_trunking_encapsulation",
    "administrative_dot1q_ethertype",
    "operational_dot1q_ethertype",
    "negotiation_of_trunking",
    "administrative_native_vlan_tagging",
    "operational_native_vlan_tagging",
    "trunk_vlans_allowed",
    "pruning_vlans_enabled",
    "capture_mode",
    "capture_vlans_allowed",
    "protected",
    "unknown_unicast_blocked",
    "unknown_multicast_blocked",
    "appliance_trust",
    "operational_private_vlan",
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _is_placeholder(value: str) -> bool:
    """Return True for placeholder values that should be omitted."""
    return value.strip().lower() in {"", "none", "n/a", "-"}


def _parse_vlan_field(value: str) -> tuple[int, str | None]:
    """Parse a VLAN field value like '1 (default)' or '21 (Corp-10)'.

    Returns:
        Tuple of (vlan_id, vlan_name_or_none).
    """
    m = _VLAN_WITH_NAME_RE.match(value)
    if m:
        return int(m.group(1)), m.group(2)
    # Pure integer fallback
    return int(value), None


def _normalize_label(label: str) -> str:
    """Normalize a CLI label for consistent matching."""
    return label.lower().strip()


def _apply_operational_mode(
    entry: dict[str, Any],
    raw: str,
) -> None:
    """Apply operational_mode and optional bundle membership.

    When a bundle is named (e.g. "Po1"), it is canonicalized to the long
    form (e.g. "Port-channel1") for consistency with the rest of the schema.
    """
    if not raw:
        return
    m = _OP_MODE_BUNDLE_RE.match(raw)
    if m:
        entry["operational_mode"] = m.group(1).strip()
        entry["operational_mode_bundle"] = canonical_interface_name(
            m.group(2).strip(), os=OS.CISCO_IOS
        )
    else:
        entry["operational_mode"] = raw.strip()


def _apply_vlan_fields(
    entry: dict[str, Any],
    fields: dict[str, str],
) -> None:
    """Parse and apply VLAN id+name fields (access, trunk native, voice)."""
    raw_access = fields.get("_access_vlan", "")
    if raw_access.lower() != "unassigned" and not is_unset(raw_access):
        access_id, access_name = _parse_vlan_field(raw_access)
        entry["access_vlan"] = access_id
        if access_name:
            entry["access_vlan_name"] = access_name

    raw_native = fields.get("_trunk_native_vlan", "")
    if raw_native and not _is_placeholder(raw_native):
        native_id, native_name = _parse_vlan_field(raw_native)
        entry["trunk_native_vlan"] = native_id
        if native_name:
            entry["trunk_native_vlan_name"] = native_name

    raw_voice = fields.get("_voice_vlan", "")
    if raw_voice and not _is_placeholder(raw_voice):
        if raw_voice == "dot1p":
            entry["voice_vlan"] = "dot1p"
            return
        voice_id, voice_name = _parse_vlan_field(raw_voice)
        entry["voice_vlan"] = voice_id
        if voice_name:
            entry["voice_vlan_name"] = voice_name


def _apply_optional_fields(
    entry: dict[str, Any],
    fields: dict[str, str],
) -> None:
    """Apply optional string fields, omitting placeholders."""
    for field in _OPTIONAL_STR_FIELDS:
        val = fields.get(field)
        if val is not None and not _is_placeholder(val):
            entry[field] = val


def _apply_admin_private_vlan(
    entry: dict[str, Any],
    fields: dict[str, str],
) -> None:
    """Build and apply the admin_private_vlan nested dict."""
    admin_pv: dict[str, str] = {}
    for raw_label, dict_key in _ADMIN_PV_MAP.items():
        val = fields.get(raw_label)
        if val is not None and not _is_placeholder(val):
            admin_pv[dict_key] = val
    if admin_pv:
        entry["admin_private_vlan"] = admin_pv


def _build_entry(fields: dict[str, str]) -> SwitchportEntry:
    """Build a SwitchportEntry from the collected raw field values."""
    entry: dict[str, Any] = {}

    switchport = fields.get("switchport", "").strip()
    if switchport and not _is_placeholder(switchport):
        entry["switchport"] = switchport

    _apply_operational_mode(entry, fields.get("_operational_mode", ""))
    _apply_vlan_fields(entry, fields)
    _apply_optional_fields(entry, fields)
    _apply_admin_private_vlan(entry, fields)

    return cast(SwitchportEntry, entry)


def _field_key(label: str) -> str | None:
    """Keep the raw private VLAN label until the nested fields are built."""
    normalized = _normalize_label(label)
    if normalized.startswith(_ADMIN_PV_PREFIX) and normalized in _ADMIN_PV_MAP:
        return normalized
    return _FIELD_LABEL_MAP.get(normalized)


def _append_continuation(key: str, text: str, fields: dict[str, str]) -> None:
    """Append a wrapped continuation line to the value stored under *key*.

    Wrapped VLAN lists end with a comma and are joined directly; values
    that start on the next line (empty label value) take the text as-is;
    anything else is joined with a single space.
    """
    prev = fields.get(key, "")
    if not prev or prev.endswith(","):
        fields[key] = prev + text
    else:
        fields[key] = f"{prev} {text}"


def _process_line(
    line: str,
    fields: dict[str, str],
    last_key: str | None,
    *,
    strict: bool,
) -> str | None:
    """Process one line within an interface block.

    Returns:
        The fields key subsequent continuation lines should append to.
    """
    # Special-case: "Capture Mode Disabled" (no colon).
    m_cap = _CAPTURE_MODE_RE.match(line)
    if m_cap:
        if strict and "capture_mode" in fields:
            raise ValueError(f"Duplicate switchport field: {line}")
        fields["capture_mode"] = m_cap.group(1)
        return None

    # Standard "Label: value" line
    m_kv = _KV_RE.match(line)
    if m_kv:
        key = _field_key(m_kv[1])
        if strict and (key is None or key in fields):
            raise ValueError(f"Unknown or duplicate switchport field: {line}")
        if key is not None:
            fields[key] = m_kv[2]
        return key

    # Indented continuation of the previous field's wrapped value
    m_cont = _CONTINUATION_RE.match(line)
    if m_cont and last_key is not None:
        if strict and not ("vlan" in last_key and re.fullmatch(r"[\d,-]+", m_cont[1])):
            raise ValueError(f"Invalid switchport continuation: {line}")
        _append_continuation(last_key, m_cont.group(1), fields)
        return last_key

    if strict and line.strip():
        raise ValueError(f"Invalid switchport row: {line}")
    return None


# ---------------------------------------------------------------------------
# Main parser
# ---------------------------------------------------------------------------


@register(
    OS.CISCO_IOS, rf"show interfaces (?P<interface>{INTERFACE_ARGUMENT}) switchport"
)
@register(
    OS.CISCO_IOSXE, rf"show interfaces (?P<interface>{INTERFACE_ARGUMENT}) switchport"
)
@register(OS.CISCO_IOS, "show interfaces switchport")
@register(OS.CISCO_IOSXE, "show interfaces switchport")
class ShowInterfacesSwitchportParser(
    BaseParser[
        "ShowInterfacesSwitchportResult", "ShowInterfacesSwitchportResultWithNulls"
    ]
):
    """Parser for 'show interfaces switchport' on Cisco IOS and IOS-XE.

    Parses switchport configuration for each interface including
    administrative/operational mode, trunking encapsulation, VLANs,
    private-VLAN configuration, capture mode, and port-protection flags.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.SWITCHING, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesSwitchportResult:
        """Parse 'show interfaces switchport' output on Cisco IOS / IOS-XE.

        Args:
            output: Raw CLI output from the command.

        Returns:
            Parsed switchport data keyed by canonical interface name.

        Raises:
            ValueError: If no interfaces are found in the output.
        """
        return _parse_switchports(output)


def _has_unassigned_vlan(output: str) -> bool:
    """Earlier layouts use the final access VLAN label and tolerate extra rows."""
    for block in re.split(r"(?m)^Name:\s+\S+[ \t]*\r?$", output)[1:]:
        values = re.findall(r"(?im)^Access Mode VLAN[ \t]*:(.*)$", block)
        if values and values[-1].strip().lower() in {
            "unassigned",
            "--",
            "not set",
            "unknown",
        }:
            return True
    return False


def _parse_switchports(output: str) -> ShowInterfacesSwitchportResult:
    interfaces: dict[str, SwitchportEntry] = {}
    current_name: str | None = None
    current_fields: dict[str, str] = {}
    last_key: str | None = None
    unassigned = _has_unassigned_vlan(output)

    if unassigned:
        output = command_body(output, r"show interfaces?(?: \S+)? switchport")
    for line in output.splitlines():
        # Interface name header — flush previous block first
        m_name = _NAME_RE.match(line)
        if m_name:
            if current_name is not None:
                interfaces[current_name] = _build_entry(current_fields)
            current_name = canonical_interface_name(m_name.group(1), os=OS.CISCO_IOS)
            if unassigned and current_name in interfaces:
                raise ValueError(f"Duplicate switchport: {line}")
            current_fields = {}
            last_key = None
            continue

        if current_name is None:
            continue

        last_key = _process_line(line, current_fields, last_key, strict=unassigned)

    # Flush trailing interface block
    if current_name is not None:
        interfaces[current_name] = _build_entry(current_fields)

    if not interfaces:
        msg = "No interfaces found in output"
        raise ValueError(msg)

    return ShowInterfacesSwitchportResult(interfaces=interfaces)


@register(OS.CISCO_IOS, r"show interface (?P<interface>\S+) switchport")
class ShowInterfaceSwitchportParser(
    BaseParser[SwitchportEntry, "SwitchportEntryWithNulls"]
):
    """Return the requested port's settings, including routed port state."""

    tags: ClassVar[frozenset[ParserTag]] = ShowInterfacesSwitchportParser.tags

    @classmethod
    def parse(cls, output: str) -> SwitchportEntry:
        """Use the same field and continuation rules as the full table."""
        ports = _parse_switchports(output)["interfaces"]
        (entry,) = ports.values()
        return entry
