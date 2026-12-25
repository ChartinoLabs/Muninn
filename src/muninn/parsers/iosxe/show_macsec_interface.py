"""Parse IOS-XE show macsec interface <interface> output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_macsec_interface import (
        ShowMacsecInterfaceResultWithNulls,
    )


Sci = Annotated[str, SchemaDoc("Secure channel identifier.")]
CounterName = Annotated[str, SchemaDoc("Packet or byte counter label.")]


class Capabilities(TypedDict, total=False):
    """Frame, cipher, and secure channel capabilities."""

    icv_length: int
    data_length_change_supported: str
    max_rx_sa: int
    max_tx_sa: int
    max_rx_sc: int
    max_tx_sc: int
    validate_frames: str
    pn_threshold_notification_support: str
    ciphers_supported: list[str]


class Cleartag(TypedDict):
    """Clear tag type and VLAN ID."""

    type: str
    vlan_id1: NotRequired[int]


class Channel(TypedDict, total=False):
    """Current channel, association, and separate counter blocks."""

    sc_state: str
    elapsed_time: str
    start_time: str
    current_an: int
    previous_an: int
    next_pn: int
    rx_sa_count: int
    sa_state: str
    confidentiality: str
    sak_unchanged: str
    sa_create_time: str
    sa_start_time: str
    sc_statistics: dict[CounterName, int]
    sa_statistics: dict[CounterName, int]


class Direction(TypedDict):
    """Secure channels and port-wide statistics for one direction."""

    channels: dict[Sci, Channel]
    port_statistics: NotRequired[dict[CounterName, int]]


class ShowMacsecInterfaceResult(TypedDict):
    """MACsec configuration and operational data for one interface."""

    macsec: str
    replay_protect: NotRequired[str]
    replay_window: NotRequired[int]
    include_sci: NotRequired[str]
    use_es_enable: NotRequired[str]
    use_scb_enable: NotRequired[str]
    admin_pt2pt_mac: NotRequired[str]
    pt2pt_mac_operational: NotRequired[str]
    cipher: NotRequired[str]
    confidentiality_offset: NotRequired[int]
    capabilities: NotRequired[Capabilities]
    access_control: NotRequired[str]
    cleartag_details: NotRequired[Cleartag]
    transmit: NotRequired[Direction]
    receive: NotRequired[Direction]


_SETTINGS = {
    "Replay protect": "replay_protect",
    "Replay window": "replay_window",
    "Include SCI": "include_sci",
    "Use ES Enable": "use_es_enable",
    "Use SCB Enable": "use_scb_enable",
    "Admin Pt2Pt MAC": "admin_pt2pt_mac",
    "Pt2Pt MAC Operational": "pt2pt_mac_operational",
    "Cipher": "cipher",
    "Confidentiality Offset": "confidentiality_offset",
}
_CAPABILITIES = {
    "ICV length": "icv_length",
    "Data length change supported": "data_length_change_supported",
    "Max. Rx SA": "max_rx_sa",
    "Max. Tx SA": "max_tx_sa",
    "Max. Rx SC": "max_rx_sc",
    "Max. Tx SC": "max_tx_sc",
    "Validate Frames": "validate_frames",
    "PN threshold notification support": "pn_threshold_notification_support",
}
_CHANNEL = {
    "SC state": "sc_state",
    "Elapsed time": "elapsed_time",
    "Start time": "start_time",
    "Current AN": "current_an",
    "Previous AN": "previous_an",
    "Next PN": "next_pn",
    "RX SA Count": "rx_sa_count",
    "SA State": "sa_state",
    "Confidentiality": "confidentiality",
    "SAK Unchanged": "sak_unchanged",
    "SA Create time": "sa_create_time",
    "SA Start time": "sa_start_time",
}
_NUMBERS = {
    "replay_window",
    "confidentiality_offset",
    "icv_length",
    "max_rx_sa",
    "max_tx_sa",
    "max_rx_sc",
    "max_tx_sc",
    "current_an",
    "previous_an",
    "next_pn",
    "rx_sa_count",
}


def _fields(lines: Lines, labels: dict[str, str]) -> dict[str, str | int]:
    fields: dict[str, str | int] = {}
    seen = set()
    while (label := lines.next_line.partition(":")[0].strip()) in labels:
        row = lines.expect(r"[^:]+:\s*(.+)")
        key = labels[label]
        if key in seen:
            raise ValueError(f"Duplicate MACsec field: {row[0]}")
        seen.add(key)
        if has_value(row[1]):
            if key in _NUMBERS and not row[1].isdecimal():
                raise ValueError(f"Invalid MACsec number: {row[0]}")
            fields[key] = int(row[1]) if key in _NUMBERS else row[1]
    return fields


def _capabilities(lines: Lines) -> Capabilities:
    caps = cast(Capabilities, _fields(lines, _CAPABILITIES))
    if cipher := lines.value(r"Ciphers supported\s*:\s*(\S+)"):
        caps["ciphers_supported"] = [cipher]
        while more := lines.take(r"[^:\s]+"):
            caps["ciphers_supported"].append(more[0])
    return caps


def _counters(lines: Lines) -> dict[str, int]:
    return lines.counts(r"([A-Za-z-]+(?: [A-Za-z-]+)* (?:[Pp]kts|Bytes))\s*:?\s+")


def _channel(lines: Lines) -> Channel:
    channel = cast(Channel, _fields(lines, _CHANNEL))
    if lines.take("SC Statistics"):
        channel["sc_statistics"] = _counters(lines)
    if lines.take("SA Statistics"):
        channel["sa_statistics"] = _counters(lines)
    return channel


def _direction(lines: Lines, name: str) -> Direction | None:
    direction = Direction(channels={})
    if lines.take(f"No {name} Secure Channels"):
        return direction
    if not lines.take(f"{name} Secure Channels"):
        return None
    while row := lines.take(r"SCI\s*:\s*(\S+)"):
        add(direction["channels"], row[1], _channel(lines), row[0])
    if lines.take("Port Statistics"):
        direction["port_statistics"] = _counters(lines)
    return direction


@register(
    OS.CISCO_IOSXE,
    rf"show macsec interface (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show macsec interface <interface>",
)
class ShowMacsecInterfaceParser(
    BaseParser[ShowMacsecInterfaceResult, "ShowMacsecInterfaceResultWithNulls"]
):
    """Parse show macsec interface <interface>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MACSEC})

    @classmethod
    def parse(cls, output: str) -> ShowMacsecInterfaceResult:
        """Read show macsec interface <interface> output."""
        lines = Lines("\n".join(cli_lines(output)))
        state = lines.expect("MACsec is (.+)")
        result = cast(
            ShowMacsecInterfaceResult, {"macsec": state[1], **_fields(lines, _SETTINGS)}
        )
        if lines.take("Capabilities"):
            result["capabilities"] = _capabilities(lines)
        if access := lines.value(r"Access control\s*:\s*(.+)"):
            result["access_control"] = access
        if lines.take("Cleartag Details"):
            tag = Cleartag(type=lines.expect(r"Type\s*:\s*(.+)")[1])
            if (vlan := lines.number(r"VlanId1\s*:\s*(.+)")) is not None:
                tag["vlan_id1"] = vlan
            result["cleartag_details"] = tag
        if transmit := _direction(lines, "Transmit"):
            result["transmit"] = transmit
        if receive := _direction(lines, "Receive"):
            result["receive"] = receive
        lines.finish()
        return result
