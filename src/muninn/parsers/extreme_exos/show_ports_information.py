"""Parse Extreme EXOS 'show ports information' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.extreme_exos._exos_fields import (
    PORT,
    PORT_LIST,
    fields,
    heading,
    lines,
    port,
    table,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.extreme_exos.show_ports_information import (
        ShowPortsInformationResultWithNulls,
    )


class PortInformation(TypedDict):
    """Port status, counts, and load sharing."""

    flags: str
    link_state: str
    elsm: NotRequired[str]
    oam: NotRequired[str]
    macsec: NotRequired[str]
    link_ups: NotRequired[int]
    num_stp: NotRequired[int]
    num_vlan: NotRequired[int]
    num_proto: NotRequired[int]
    jumbo_size: NotRequired[int]
    qos_profile: NotRequired[str]
    load_master: NotRequired[str]
    load_algorithm: NotRequired[str]


class ShowPortsInformationResult(TypedDict):
    """Port information keyed by the displayed name or number."""

    ports: dict[InterfaceName, list[PortInformation]]


_LEGACY = (
    "Port Flags Link ELSM Link Num Num Num Jumbo QOS Load",
    "State /OAM UPS STP VLAN Proto Size profile Master",
)
_MACSEC = (
    "ELSM/",
    "Port Flags Link OAM/ Link Num Num Num Jumbo QOS Load",
    "State MACsec UPS STP VLAN Proto Size profile Master",
)
_COUNTERS = ("link_ups", "num_stp", "num_vlan", "num_proto", "jumbo_size")


def _columns(row: str, start: int) -> tuple[list[str], list[str]]:
    # Both layouts use these widths relative to Link UPS. If a long counter
    # crosses a boundary, keep the whole token and its following columns.
    cells = []
    position = start
    for width in (5, 4, 5, 6, 6, 8):
        cells.append(row[position : position + width].strip())
        position += width
    tail = row[position:].split()
    words = row[start:].split()
    if [cell for cell in cells if cell] + tail != words:
        if len(words) < 5:
            raise ValueError(f"Invalid port counters: {row}")
        cells = words[:6] if len(words) > 5 else [*words, ""]
        tail = words[6:]
    return cells, tail


def _counters(row: str, start: int) -> PortInformation:
    values, tail = _columns(row, start)
    counts = dict(zip(_COUNTERS, values[:5], strict=True))
    if not any(counts.values()):
        raise ValueError(f"Missing port counters: {row}")
    entry = cast(PortInformation, fields(row, counts, numbers=_COUNTERS))
    if populated(values[5]):
        entry["qos_profile"] = values[5]
    if tail:
        if len(tail) > 2 or (populated(tail[0]) and not re.fullmatch(PORT, tail[0])):
            raise ValueError(f"Invalid load master: {row}")
        if populated(tail[0]):
            entry["load_master"] = port(tail[0])
        if len(tail) == 2 and populated(tail[1]):
            entry["load_algorithm"] = tail[1]
    return entry


def _entry(row: str, macsec: bool) -> tuple[str, PortInformation]:
    # The state can fill its column. The last status can touch Link UPS.
    name, flags = row[:10].strip(), row[10:30].strip()
    status = row.find("/", 30) - 2
    state = row[30:status].strip()
    start = status + (8 if macsec else 5)
    statuses = [item.strip() for item in row[status:start].split("/")]
    if (
        status <= 30
        or len(statuses) != (3 if macsec else 2)
        or not name
        or not re.fullmatch(r"\S+", flags)
        or not state
    ):
        raise ValueError(f"Invalid port information: {row}")
    entry = _counters(row, start)
    entry["flags"] = flags
    entry["link_state"] = state
    if populated(statuses[0]):
        entry["elsm"] = statuses[0]
    if populated(statuses[1]):
        entry["oam"] = statuses[1]
    if macsec and populated(statuses[2]):
        entry["macsec"] = statuses[2]
    return port(name), entry


@register(OS.EXTREME_EXOS, "show ports information port-number")
@register(
    OS.EXTREME_EXOS,
    rf"show ports (?P<ports>mgmt|{PORT_LIST}) information",
    doc_template="show ports <ports> information",
)
@register(
    OS.EXTREME_EXOS,
    rf"show ports (?P<ports>mgmt|{PORT_LIST}) information port-number",
    doc_template="show ports <ports> information port-number",
)
@register(OS.EXTREME_EXOS, "show ports information")
class ShowPortsInformationParser(
    BaseParser[ShowPortsInformationResult, "ShowPortsInformationResultWithNulls"]
):
    """Parse 'show ports information'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowPortsInformationResult:
        """Parse the output of 'show ports information'."""
        rows = lines(output)
        macsec = bool(rows and rows[0].strip() == "ELSM/")
        data, tail = table(heading(rows, *(_MACSEC if macsec else _LEGACY)), "=+")
        for line in tail:
            if not re.match(
                r"(?:> indicates Port Display Name |Flags : |\s+\w - )", line
            ):
                raise ValueError(f"Unexpected port legend: {line}")
        # Different ports can have identical or identically truncated names.
        ports: dict[str, list[PortInformation]] = {}
        for row in data:
            name, entry = _entry(row, macsec)
            if name in ports and re.fullmatch(PORT, name):
                raise ValueError(f"Duplicate port: {row}")
            ports.setdefault(name, []).append(entry)
        return {"ports": ports}
