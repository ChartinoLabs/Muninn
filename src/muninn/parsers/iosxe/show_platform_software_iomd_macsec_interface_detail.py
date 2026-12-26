"""Parse IOS-XE IOMD MACsec channel details."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import CELL, add, cli_lines, number_fields, read_fields
from ._security import NUMBER, PLACEHOLDER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_iomd_macsec_interface_detail import (
        ShowPlatformSoftwareIomdMacsecInterfaceDetailResultWithNulls,
    )

Subport = Annotated[str, SchemaDoc("MACsec subport number.")]
Direction = Annotated[str, SchemaDoc("Secure channel direction (Tx or Rx).")]
ScIndex = Annotated[str, SchemaDoc("SC index in the channel heading.")]
RuleIndex = Annotated[str, SchemaDoc("Index printed in rule_info brackets.")]


class HashData(TypedDict, total=False):
    """MACsec hash lookup data."""

    port: int
    subport: int
    sa_index: int


class ChannelCounts(TypedDict, total=False):
    """SA installation and deletion statistics."""

    install_rx_count: int
    install_tx_count: int
    delete_rx_count: int
    install_rx_fail_count: int
    install_tx_fail_count: int
    delete_rx_fail_count: int
    rx_sa_same_an_count: int


class Channel(TypedDict, total=False):
    """Secure channel association, index, and protection settings."""

    prev_an: int
    cur_an: int
    sci: str
    sa_index: int
    vport_index: int
    rule_index: int
    secy_index: int
    sc_index: int
    mtt_label: int
    rule_info: dict[RuleIndex, int]
    key_len: int
    hashkey_len: int
    bypass: int
    next_pn: int
    conf_offset: int
    encrypt: int
    vlan: int
    end_station: int
    scb: int
    cipher: str
    replay_protect: int
    replay_window_size: int
    decrypt_frames: int
    validate_frames: int
    hash_data: HashData
    delay_protection: list[int]
    counters: ChannelCounts


class ShowPlatformSoftwareIomdMacsecInterfaceDetailResult(TypedDict):
    """Port details by subport, direction, and channel index."""

    port: int
    subports: dict[Subport, dict[Direction, dict[ScIndex, Channel]]]
    warmboot_device_ids: NotRequired[list[int]]


_HEADER = r"Port:\s*(\d+), Subport:\s*(\d+), (\S+) SC index:\s*(\d+)"
_SIGNED = rf"(?:(-?\d+)|{PLACEHOLDER})"
_INDICES = rf"SA index: {_SIGNED}, vport index: {_SIGNED}, rule index: {_SIGNED}"
_EXTENDED = (
    rf"SA idx: {_SIGNED}, vport idx: {_SIGNED}, rule idx: {_SIGNED} "
    rf"secy[ _]idx: {_SIGNED}, sc[ _]idx: {_SIGNED}, mtt_label: {_SIGNED}"
    rf"((?: rule_info\[\d+\]: (?:-?\d+|{PLACEHOLDER}))+)"
)
_HASH = rf"Macsec hash data: Port: {NUMBER}, Subport: {NUMBER}, sa_index: {_SIGNED}"
_SETTINGS = {
    "key_len": "key_len",
    "hashkey_len": "hashkey_len",
    "bypass": "bypass",
    "nextPn": "next_pn",
    "conf_offset": "conf_offset",
    "encrypt": "encrypt",
    "vlan": "vlan",
    "end_station": "end_station",
    "scb": "scb",
    "cipher": "cipher",
    "replay_protect": "replay_protect",
    "replay_window_size": "replay_window_size",
    "decrypt_frames": "decrypt_frames",
    "validate_frames": "validate_frames",
}
_COUNTS = {
    "Install Rx Count": "install_rx_count",
    "Install Tx Count": "install_tx_count",
    "Delete Rx Count": "delete_rx_count",
    "Install Rx Fail Count": "install_rx_fail_count",
    "Install Tx Fail Count": "install_tx_fail_count",
    "Delete Rx Fail Count": "delete_rx_fail_count",
    "Rx SA Same AN Count": "rx_sa_same_an_count",
}


def _indices(lines: Lines) -> Channel:
    keys = ("sa_index", "vport_index", "rule_index")
    if row := lines.take(_INDICES):
        return cast(Channel, number_fields(row, *keys))
    if not (row := lines.take(_EXTENDED)):
        return {}
    keys = (*keys, "secy_index", "sc_index", "mtt_label")
    entry = cast(
        Channel,
        {
            key: int(value)
            for key, value in zip(keys, row.groups()[:6], strict=True)
            if value is not None
        },
    )
    seen: set[str] = set()
    for rule in re.finditer(rf"rule_info\[(\d+)\]: {_SIGNED}", row[7]):
        if rule[1] in seen:
            raise ValueError(f"Duplicate MACsec rule: {row[0]}")
        seen.add(rule[1])
        if rule[2]:
            entry.setdefault("rule_info", {})[rule[1]] = int(rule[2])
    return entry


def _settings(lines: Lines) -> Channel:
    rows: list[str] = []
    seen: set[str] = set()
    while (key := lines.next_line.partition(":")[0]) in _SETTINGS:
        if key in seen:
            raise ValueError(f"Duplicate MACsec field: {lines.next_line}")
        seen.add(key)
        rows.append(lines.rows.popleft())
    fields = read_fields(
        rows, _SETTINGS, set(_SETTINGS.values()) - {"cipher"}, strict=True
    )
    return cast(Channel, fields)


def _counts(lines: Lines) -> ChannelCounts:
    counts: dict[str, int] = {}
    seen: set[str] = set()
    while row := lines.take(rf"(.+ Count)\s+{NUMBER}"):
        key = _COUNTS.get(row[1])
        if not key or key in seen:
            raise ValueError(f"Unexpected or duplicate MACsec counter: {row[0]}")
        seen.add(key)
        if row[2]:
            counts[key] = int(row[2])
    return cast(ChannelCounts, counts)


def _channel(lines: Lines) -> Channel:
    entry = Channel()
    if row := lines.take(rf"Prev AN: {NUMBER}, Cur AN: {NUMBER}"):
        entry.update(cast(Channel, number_fields(row, "prev_an", "cur_an")))
    if sci := lines.value(rf"sci:\s*({CELL})"):
        entry["sci"] = sci
    entry.update(_indices(lines))
    entry.update(_settings(lines))
    if row := lines.take(_HASH):
        entry["hash_data"] = cast(
            HashData, number_fields(row, "port", "subport", "sa_index")
        )
    # Some Tx blocks print the delay setting twice.
    while row := lines.take(rf"Delay protection: {NUMBER}"):
        if row[1]:
            entry.setdefault("delay_protection", []).append(int(row[1]))
    if counts := _counts(lines):
        entry["counters"] = counts
    if not entry:
        raise ValueError(f"Missing MACsec parameters before: {lines.next_line}")
    return entry


def _warmboot(lines: Lines) -> list[int]:
    ids = []
    while lines.rows:
        row = lines.expect(r"DeviceID\s+(\d+)")
        device_id = int(row[1])
        if device_id in ids:
            raise ValueError(f"Duplicate warmboot ID: {row[0]}")
        ids.append(device_id)
    if not ids:
        raise ValueError("Missing warmboot device IDs")
    return ids


@register(
    OS.CISCO_IOSXE,
    r"show platform software iomd (?P<line_card>\d+(?:/\d+)?) "
    r"macsec interface (?P<interface>\S+) detail",
    doc_template="show platform software iomd <line-card> "
    "macsec interface <interface> detail",
)
class ShowPlatformSoftwareIomdMacsecInterfaceDetailParser(
    BaseParser[
        ShowPlatformSoftwareIomdMacsecInterfaceDetailResult,
        "ShowPlatformSoftwareIomdMacsecInterfaceDetailResultWithNulls",
    ]
):
    """Parse IOMD MACsec channel details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.MACSEC, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareIomdMacsecInterfaceDetailResult:
        """Read channels and the optional warmboot section."""
        lines = Lines.from_rows(cli_lines(output))
        port = lines.expect(r"Macsec detail info for Port:\s*(\d+)")
        result = ShowPlatformSoftwareIomdMacsecInterfaceDetailResult(
            port=int(port[1]), subports={}
        )
        while lines.take(r"\*+"):
            header = lines.expect(_HEADER)
            if header[1] != port[1]:
                raise ValueError(f"Unexpected MACsec port: {header[0]}")
            lines.expect(r"\*+")
            channels = (
                result["subports"].setdefault(header[2], {}).setdefault(header[3], {})
            )
            add(channels, header[4], _channel(lines), header[0])
        if lines.take("Warmboot Info"):
            result["warmboot_device_ids"] = _warmboot(lines)
        lines.finish()
        if not result["subports"]:
            raise ValueError("Missing MACsec channels")
        return result
