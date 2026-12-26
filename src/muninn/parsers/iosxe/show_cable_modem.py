"""Parse IOS-XE 'show cable modem' tables and filtered variants."""

import math
import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._columns import is_unset
from ._fields import CELL, add, sparse_row
from ._security import IP_ADDRESS, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cable_modem import CableModemResultWithNulls

ModemMac = Annotated[str, SchemaDoc("Cable modem MAC address.")]


class CableModem(TypedDict, total=False):
    """Status, signal measurements, and subscriber data for one cable modem."""

    ip_address: str
    interface: str
    mac_state: str
    primary_sid: int
    rx_power_dbmv: float
    timing_offset: int
    num_cpe: int
    dip: str
    device_class: str


class CableModemResult(TypedDict):
    """Cable modems by MAC address."""

    modems: dict[ModemMac, CableModem]


def _measurements(entry: CableModem, row: re.Match[str]) -> None:
    try:
        if not is_unset(row[5]):
            entry["primary_sid"] = int(row[5])
        if not is_unset(row[6]):
            power = float(row[6])
            if not math.isfinite(power):
                raise ValueError
            entry["rx_power_dbmv"] = power
        if not is_unset(row[7]):
            entry["timing_offset"] = int(row[7])
        if not is_unset(row[8]):
            entry["num_cpe"] = int(row[8])
    except ValueError as exc:
        raise ValueError(f"Invalid modem measurement: {row[0]}") from exc


def _modem(row: re.Match[str]) -> CableModem:
    entry: CableModem = {}
    if not is_unset(row[2]):
        entry["ip_address"] = row[2]
    if not is_unset(row[3]):
        entry["interface"] = canonical_interface_name(row[3], os=OS.CISCO_IOSXE)
    if not is_unset(row[4]):
        entry["mac_state"] = row[4]
    _measurements(entry, row)
    if not is_unset(row[9]):
        entry["dip"] = row[9]
    if row.lastindex == 10 and not is_unset(row[10]):
        entry["device_class"] = row[10]
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show cable modem rpd name (?P<name>[^\s|]+)",
    doc_template="show cable modem rpd name <name>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show cable modem rpd id (?P<mac>{MAC_ADDRESS})",
    doc_template="show cable modem rpd id <mac>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show cable modem rpd (?P<address>{IP_ADDRESS}|{MAC_ADDRESS})",
    doc_template="show cable modem rpd <address>",
)
@register(
    OS.CISCO_IOSXE,
    r"show cable modem cable (?P<interface>[^\s|]+)",
    doc_template="show cable modem cable <interface>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show cable modem (?P<address>{IP_ADDRESS}|{MAC_ADDRESS})",
    doc_template="show cable modem <address>",
)
@register(OS.CISCO_IOSXE, "show cable modem")
class ShowCableModemParser(BaseParser[CableModemResult, "CableModemResultWithNulls"]):
    """Parse cable modem status tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> CableModemResult:
        """Use the two-line column labels to detect the device class column."""
        lines = Lines(output, r"show cable modem(?: [^|]+)?")
        lines.expect("D")
        header = lines.expect(
            r"MAC Address\s+IP Address\s+I/F\s+MAC\s+Prim\s+RxPwr"
            r"\s+Timing\s+Num\s+I(\s+Dev)?"
        )
        suffix = r"\s+Class" if header[1] else ""
        lines.expect(r"State\s+Sid\s+\(dBmV\)\s+Offset\s+CPE\s+P" + suffix)
        pattern = rf"({MAC_ADDRESS})" + rf"\s+({CELL})" * (9 if header[1] else 8)
        labels = header[0].replace(" Address", "_Address")
        gaps = tuple(m.start() - 1 for m in re.finditer(r"(?<=\s)\S+", labels))
        modems: dict[str, CableModem] = {}
        while lines.rows:
            lines.rows[0] = sparse_row(lines.next_line, gaps)
            row = lines.expect(pattern)
            add(modems, row[1], _modem(row), row[0])
        if not modems:
            raise ValueError("No cable modem rows")
        return {"modems": modems}
