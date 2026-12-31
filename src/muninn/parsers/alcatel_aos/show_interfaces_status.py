"""Parse Alcatel-Lucent AOS 'show interfaces status' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.alcatel_aos._aos_fields import (
    cells,
    columns,
    insert,
    lines,
    port,
    table,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.alcatel_aos.show_interfaces_status import (
        ShowInterfacesStatusResultWithNulls,
    )


class LinkValues(TypedDict, total=False):
    """Link parameters in the detected or configured column group."""

    speed_mbps: int | str
    duplex: str
    hybrid_type: str
    hybrid_mode: str
    pause: str
    fec: str


class InterfaceStatus(TypedDict, total=False):
    """Port settings and reported link parameters."""

    admin_status: str
    autonegotiation: str
    detected: LinkValues
    configured: LinkValues
    link_trap: str
    eee: str


class ShowInterfacesStatusResult(TypedDict):
    """Detected and configured values by port."""

    interfaces: dict[InterfaceName, InterfaceStatus]


_SLOT = (
    "DETECTED CONFIGURED Slot/ AutoNego Speed Duplex Hybrid Speed Duplex Hybrid Trap "
    "Port (Mbps) Type (Mbps) Mode LinkUpDown"
)
_CHASSIS = (
    "Chas/ DETECTED-VALUES CONFIGURED-VALUES Slot/ Admin Auto Speed Duplex Pause FEC "
    "Speed Duplex Pause FEC Link Port Status Nego (Mbps) Det (Mbps) Cfg Trap EEE"
)
_LEGEND = [
    "FF - ForcedFiber PF - PreferredFiber F - Fiber",
    "FC - ForcedCopper PC - PreferredCopper C - Copper",
]


def _values(row: str, values: list[str], *extra: str) -> LinkValues:
    fields = cells(row, ("speed_mbps", "duplex", *extra), values)
    if values[0].isdecimal():
        fields["speed_mbps"] = int(values[0])
    return cast(LinkValues, fields)


def _entry(row: str, heading: str, cuts: list[int]) -> tuple[str, InterfaceStatus]:
    parts = columns(row, cuts)
    if len(parts) != (9 if heading == _SLOT else 13):
        raise ValueError(f"Invalid interface status: {row}")
    if heading == _SLOT:
        fields = cells(row, ("autonegotiation", "link_trap"), [parts[1], parts[8]])
        detected = _values(row, parts[2:5], "hybrid_type")
        configured = _values(row, parts[5:8], "hybrid_mode")
    else:
        fields = cells(
            row,
            ("admin_status", "autonegotiation", "link_trap", "eee"),
            parts[1:3] + parts[11:],
        )
        detected = _values(row, parts[3:7], "pause", "fec")
        configured = _values(row, parts[7:11], "pause", "fec")
    entry = cast(InterfaceStatus, fields)
    if detected:
        entry["detected"] = detected
    if configured:
        entry["configured"] = configured
    return port(parts[0], row), entry


@register(OS.ALCATEL_AOS, "show interfaces status")
class ShowInterfacesStatusParser(
    BaseParser[ShowInterfacesStatusResult, "ShowInterfacesStatusResultWithNulls"]
):
    """Parse 'show interfaces status'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesStatusResult:
        """Parse the output of 'show interfaces status'."""
        rows = lines(output, cls.command, aligned=True)
        for index, row in enumerate(rows):
            if " ".join(row.split()) == _LEGEND[0]:
                if [" ".join(line.split()) for line in rows[index:]] != _LEGEND:
                    raise ValueError(f"Invalid status footer: {rows[index:]}")
                rows = rows[:index]
                break
        heading, cuts, data = table(rows, _SLOT, _CHASSIS)
        result = ShowInterfacesStatusResult(interfaces={})
        for row in data:
            name, entry = _entry(row, heading, cuts)
            insert(result["interfaces"], name, entry, row)
        return result
