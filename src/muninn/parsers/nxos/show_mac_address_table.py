"""Parser for 'show mac address-table' command on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, Literal, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_mac_address_table import (
        ShowMacAddressTableResultWithNulls,
    )

VlanKey = Annotated[str, SchemaDoc("VLAN ID or `none` when no VLAN is listed.")]
MacAddress = Annotated[str, SchemaDoc("MAC address in lowercase.")]
PortLabel = Annotated[
    str, SchemaDoc("Interface name or other text from the port column, such as `Drop`.")
]

# Entry flag character to descriptive string mapping
_ENTRY_FLAG_MAP: dict[str, str] = {
    "*": "primary",
    "+": "vpc_peer_link",
    "G": "gateway",
    "C": "control_plane",
}

# Pattern to detect port values that are normalizable interface names.
# Matches common NX-OS interface abbreviations like Eth, Po, Lo, Vlan, etc.
_INTERFACE_PORT_PATTERN = re.compile(r"^(?:Eth|Po|Lo|Vlan|mgmt|nve|Tu|Fa|Gi|Te)\S*$")


class MacTableEntry(TypedDict):
    """Intermediate row from the CLI line (includes keys used only for nesting)."""

    mac_address: str
    type: str
    secure: bool
    ntfy: bool
    port: str
    is_routed: bool
    vlan: NotRequired[int]
    age: NotRequired[int]
    entry_flag: NotRequired[str]


class MacTableRow(TypedDict, total=False):
    """Leaf under ``mac_table[vlan_key][mac_key][port]``."""

    kind: Literal["unicast"]
    type: str
    secure: bool
    ntfy: bool
    port: str
    is_routed: bool
    age: NotRequired[int]
    entry_flag: NotRequired[str]


class ShowMacAddressTableResult(TypedDict):
    """Schema for 'show mac address-table' parsed output."""

    mac_table: dict[VlanKey, dict[MacAddress, dict[PortLabel, MacTableRow]]]


def _vlan_segment_key(entry: MacTableEntry) -> str:
    """Outer key: numeric VLAN id, or ``none`` when VLAN is absent (``-`` column)."""
    if "vlan" not in entry:
        return "none"
    return str(entry["vlan"])


def _row_from_entry(entry: MacTableEntry) -> MacTableRow:
    """Strip ``vlan`` / ``mac_address``; they appear only as parent keys."""
    row: MacTableRow = {
        "type": entry["type"],
        "secure": entry["secure"],
        "ntfy": entry["ntfy"],
        "port": entry["port"],
        "is_routed": entry["is_routed"],
    }
    if "age" in entry:
        row["age"] = entry["age"]
    if "entry_flag" in entry:
        row["entry_flag"] = entry["entry_flag"]
    return row


def _nest_mac_table(
    entries: list[MacTableEntry],
    *,
    strict: bool,
) -> dict[str, dict[str, dict[str, MacTableRow]]]:
    """Build ``vlan -> mac -> port -> row``."""
    mac_table: dict[str, dict[str, dict[str, MacTableRow]]] = {}
    for entry in entries:
        vk = _vlan_segment_key(entry)
        mk = entry["mac_address"]
        ports = mac_table.setdefault(vk, {}).setdefault(mk, {})
        if strict and entry["port"] in ports:
            raise ValueError(f"Duplicate MAC table entry for {mk} on {entry['port']}")
        ports[entry["port"]] = _row_from_entry(entry)
    return mac_table


@register(
    OS.CISCO_NXOS,
    r"show mac address-table local vni (?P<vni>\d+)",
    doc_template="show mac address-table local vni <vni>",
)
@register(OS.CISCO_NXOS, "show mac address-table")
class ShowMacAddressTableParser(
    BaseParser[ShowMacAddressTableResult, "ShowMacAddressTableResultWithNulls"]
):
    """Parser for 'show mac address-table' command on NX-OS.

    Parses the MAC address table showing L2 forwarding entries including
    VLAN, MAC address, type, age, security flags, and port information.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.MAC,
            ParserTag.SWITCHING,
        }
    )

    # Match MAC table entry lines. The format is:
    # [flag] VLAN  MAC_ADDRESSESS  TYPE  AGE  SECURE  NTFY  PORTS [extra]
    #
    # Examples:
    # *   10     aaaa.bbff.8888   static   -         F      F    Eth1/2
    # G    -     0000.deff.6c9d   static   -         F      F    sup-eth1(R)
    # + 100     0000.0000.1111   dynamic  NA        F      F    Po100
    #   2000     7e00.c0ff.0007   static   -         F      F    vPC Peer-Link(R)
    _ENTRY_PATTERN = re.compile(
        r"^(?P<flag>[*+GC])?\s*"
        r"(?P<vlan>\d+|-)\s+"
        rf"(?P<mac>{MAC_ADDRESS})\s+"
        r"(?P<type>\S+)\s+"
        r"(?:(?P<age>\d+|--?|(?i:n/?a|none|unknown)|~~~)\s+)?"
        r"(?P<secure>[FT])\s+"
        r"(?P<ntfy>[FT])\s+"
        r"(?P<port>\S+(?:\s+\S+)*?)\s*$"
    )

    @classmethod
    def _parse_entry(cls, match: re.Match[str]) -> MacTableEntry:
        """Build a MacTableEntry from a regex match.

        Args:
            match: Regex match object from _ENTRY_PATTERN.

        Returns:
            Parsed MAC table entry dictionary.
        """
        flag_char = match.group("flag")
        vlan_str = match.group("vlan")
        age_str = match.group("age")
        port_raw = match.group("port").strip()

        # Determine if port has the routed indicator (R)
        is_routed = "(R)" in port_raw

        # Normalize interface abbreviations (Eth -> Ethernet, Po -> Port-channel)
        # but leave special values like Drop, sup-eth1(R), vPC Peer-Link(R) as-is
        if _INTERFACE_PORT_PATTERN.match(port_raw):
            port_raw = canonical_interface_name(port_raw, os=OS.CISCO_NXOS)

        entry: MacTableEntry = {
            "mac_address": match.group("mac").lower(),
            "type": match.group("type"),
            "secure": match.group("secure") == "T",
            "ntfy": match.group("ntfy") == "T",
            "port": port_raw,
            "is_routed": is_routed,
        }

        # Only include optional fields when they have a meaningful value
        if vlan_str != "-":
            entry["vlan"] = int(vlan_str)

        if age_str and age_str.isdecimal():
            entry["age"] = int(age_str)

        if flag_char and flag_char in _ENTRY_FLAG_MAP:
            entry["entry_flag"] = _ENTRY_FLAG_MAP[flag_char]

        return entry

    @classmethod
    def parse(cls, output: str) -> ShowMacAddressTableResult:
        """Parse 'show mac address-table' output on NX-OS.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed MAC address table with nested ``mac_table``.

        Raises:
            ValueError: If no MAC table entries found in output.
        """
        entries: list[MacTableEntry] = []

        # Only a local VNI echo distinguishes this table from the released
        # unfiltered command, which ignores non-entry lines.
        local = re.match(
            r"(?:\S*[#>]\s*)?show mac address-table local vni ", output.lstrip(), re.I
        )
        if local:
            output = re.sub(
                rf"([FT] +[FT])[ \t]*\r?\n[ \t]+(?={INTERFACE_NAME})", r"\1 ", output
            )
        in_table = False
        for raw in output.splitlines():
            line = raw.strip()
            if not line or re.fullmatch(r"[-+]+|\S*[#>]", line):
                continue
            if " ".join(line.split()) == "VLAN MAC Address Type age Secure NTFY Ports":
                in_table = True
                continue
            if match := cls._ENTRY_PATTERN.match(line):
                entries.append(cls._parse_entry(match))
            elif local and in_table:
                raise ValueError(f"Invalid MAC table row: {line}")

        if not entries:
            msg = "No MAC address table entries found in output"
            raise ValueError(msg)

        return ShowMacAddressTableResult(
            mac_table=_nest_mac_table(entries, strict=bool(local))
        )
