"""Parse test vdsl option <option1> <option2> on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, number_fields
from muninn.parsers.iosxe._security import NUMBER, Lines, is_reported
from muninn.registry import register
from muninn.schema import SequenceNumber
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.test_vdsl_option import TestVdslOptionResultWithNulls


class Ends(TypedDict, total=False):
    """Central office and customer premises values."""

    co: str
    cpe: str


class Firmware(TypedDict):
    """SFP firmware or upgrade file."""

    file: NotRequired[str]
    size: NotRequired[int]
    version: NotRequired[str]
    offset: NotRequired[str]
    info: NotRequired[str]


class Port(TypedDict):
    """VDSL port diagnostics."""

    slot: int
    slot_port: int
    bay: int
    port: int
    name: str
    metanoia_port: int
    sfp_type: str
    state: str
    count: NotRequired[int]
    mac: str
    choice: str
    hw_interface: str
    sw_interface: str
    firmware: Firmware
    upgrade: NotRequired[Firmware]
    sfp_version: str
    notification_seq: NotRequired[str]
    notification_count: NotRequired[str]
    stat_cycle: NotRequired[int]
    vdsl_state: str
    ebm_tx: NotRequired[int]
    ebm_rx: NotRequired[int]
    ebm_wait_timeout: NotRequired[int]
    ebm_rx_loss: NotRequired[int]
    g994_vid: NotRequired[Ends]
    serial_number: NotRequired[Ends]
    version: NotRequired[Ends]
    capability: NotRequired[Ends]
    line_attn_up: NotRequired[int]
    line_attn_down: NotRequired[int]


class TestVdslOptionResult(TypedDict):
    """VDSL debug flags and ports by sequence number."""

    debug_flags: str
    ports: dict[SequenceNumber, Port]


def _ends(lines: Lines, label: str) -> Ends:
    row = lines.expect(label + r" CO:\s*(.*?)\s*CPE:\s*(.*)")
    ends = Ends()
    if is_reported(row[1]):
        ends["co"] = row[1]
    if is_reported(row[2]):
        ends["cpe"] = row[2]
    return ends


def _file(lines: Lines, label: str) -> Firmware:
    row = lines.expect(
        label + rf" file: (.+), size={NUMBER}, version=(\S*)(?: offset=(\S+))?"
    )
    result = Firmware()
    if row[2]:
        result["size"] = int(row[2])
    if row[1] != "[]" and is_reported(row[1]):
        result["file"] = row[1]
    if is_reported(row[3]):
        result["version"] = row[3]
    if row[4] and is_reported(row[4]):
        result["offset"] = row[4]
    if info := lines.value(label + r" file info:\s*(.*)"):
        result["info"] = info
    return result


def _port(lines: Lines, header: re.Match[str]) -> Port:
    sfp = lines.expect(rf"MetanoiaPort=(\d+) SFP type: (\S+) State: (\S+) cnt={NUMBER}")
    mac = lines.expect(r"MAC:(\S+) Choice:(\S+)")
    interfaces = lines.expect(r"hw interface:(\S+) sw interface:(\S+)")
    firmware = _file(lines, "Firmware")
    upgrade = (
        _file(lines, "Upgrade") if lines.next_line.startswith("Upgrade file:") else None
    )
    version = lines.expect(r"SFP version: (.+)")
    notification = lines.take(
        rf"Notification Seq: (\S+) cnt: (\S+) Stat Cycle:{NUMBER}"
    )
    state = lines.expect(r"VDSL State: (.+)")
    port = Port(
        firmware=firmware,
        sfp_version=version[1],
        vdsl_state=state[1],
        slot=int(header[2]),
        slot_port=int(header[3]),
        bay=int(header[4]),
        port=int(header[5]),
        name=header[6],
        metanoia_port=int(sfp[1]),
        sfp_type=sfp[2],
        state=sfp[3],
        mac=mac[1],
        choice=mac[2],
        hw_interface=canonical_interface_name(interfaces[1], os=OS.CISCO_IOSXE),
        sw_interface=canonical_interface_name(interfaces[2], os=OS.CISCO_IOSXE),
    )
    if sfp[4]:
        port["count"] = int(sfp[4])
    if upgrade is not None:
        port["upgrade"] = upgrade
    if notification:
        if is_reported(notification[1]):
            port["notification_seq"] = notification[1]
        if is_reported(notification[2]):
            port["notification_count"] = notification[2]
        if notification[3]:
            port["stat_cycle"] = int(notification[3])
    _readings(lines, port)
    return port


def _readings(lines: Lines, port: Port) -> None:
    fields = cast(dict, port)
    if ebm := lines.take(rf"EBM Tx: {NUMBER} Rx: {NUMBER}"):
        fields.update(number_fields(ebm, "ebm_tx", "ebm_rx"))
    if errors := lines.take(rf"EBM Wait Timeout: {NUMBER} Rx Loss: {NUMBER}"):
        fields.update(number_fields(errors, "ebm_wait_timeout", "ebm_rx_loss"))
    for label, key in (
        ("G994 vid", "g994_vid"),
        ("Serial No", "serial_number"),
        ("Version", "version"),
        ("Capability", "capability"),
    ):
        if lines.next_line.startswith(label + " CO:"):
            if ends := _ends(lines, label):
                fields[key] = ends
    if attn := lines.take(rf"Line Attn: UP: {NUMBER} DOWN: {NUMBER}"):
        fields.update(number_fields(attn, "line_attn_up", "line_attn_down"))


@register(
    OS.CISCO_IOSXE,
    r"test vdsl option (?P<option1>[^\s|]+) (?P<option2>[^\s|]+)",
    doc_template="test vdsl option <option1> <option2>",
)
class TestVdslOptionParser(
    BaseParser[TestVdslOptionResult, "TestVdslOptionResultWithNulls"]
):
    """Parse test vdsl option <option1> <option2> on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> TestVdslOptionResult:
        """Read each port and its firmware and line statistics."""
        lines = Lines(output, r"test vdsl option \S+ \S+")
        result = TestVdslOptionResult(
            debug_flags=lines.expect(r"Debug flags: (\S+)")[1], ports={}
        )
        while lines.rows:
            row = lines.expect(
                r"Seq (\d+): slot=(\d+) slot_port=(\d+) bay=(\d+) port=(\d+) Name:(.+)"
            )
            add(result["ports"], row[1], _port(lines, row), row[0])
        if not result["ports"]:
            raise ValueError("Missing VDSL ports")
        return result
