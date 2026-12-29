"""Parse Aruba AOS-CX 'show bfd all-vrfs' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.aruba_aoscx._aoscx_fields import (
    cells,
    field_rows,
    fields,
    insert,
    lines,
    number,
    table,
    words,
)
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_aoscx.show_bfd_all_vrfs import ShowBfdAllVrfsResultWithNulls


SessionId = Annotated[str, SchemaDoc("BFD session number.")]


class Session(TypedDict, total=False):
    """Endpoints and state of a BFD session."""

    interface: str
    source_ip: str
    destination_ip: str
    echo: str
    state: str
    protocol: str


class Statistics(TypedDict, total=False):
    """Control packet totals across all VRFs."""

    control_packets_transmitted: int
    control_packets_received: int
    control_packets_dropped: int


class ShowBfdAllVrfsResult(TypedDict, total=False):
    """BFD status and sessions by VRF and session number."""

    admin_status: str
    echo_source_ip: str
    statistics: Statistics
    vrfs: Required[dict[VrfName, dict[SessionId, Session]]]


_HEADER = "Session Interface VRF Source IP Destination IP Echo State Protocol"
_STATS = {
    f"Total number of control packets {word}": f"control_packets_{word}"
    for word in ("transmitted", "received", "dropped")
}


def _summary(rows: list[str]) -> ShowBfdAllVrfsResult:
    result = ShowBfdAllVrfsResult(vrfs={})
    if "Statistics:" in rows:
        index = rows.index("Statistics:")
        stats = {
            key: number(value, row)
            for key, value, row in field_rows(rows[index + 1 :], _STATS)
        }
        if stats:
            result["statistics"] = cast(Statistics, stats)
        rows = rows[:index]
    values = fields(
        rows, {"Admin status": "admin_status", "Echo source IP": "echo_source_ip"}
    )
    if "admin_status" in values:
        result["admin_status"] = values["admin_status"]
    if "echo_source_ip" in values and values["echo_source_ip"] != "<none>":
        result["echo_source_ip"] = values["echo_source_ip"]
    return result


@register(OS.ARUBA_AOSCX, "show bfd all-vrfs")
class ShowBfdAllVrfsParser(
    BaseParser[ShowBfdAllVrfsResult, "ShowBfdAllVrfsResultWithNulls"]
):
    """Parse 'show bfd all-vrfs'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BFD, ParserTag.VRF})

    @classmethod
    def parse(cls, output: str) -> ShowBfdAllVrfsResult:
        """Read global BFD statistics and per-VRF sessions."""
        rows = lines(output, cls.command)
        index = next(
            (i for i, row in enumerate(rows) if " ".join(row.split()) == _HEADER),
            len(rows),
        )
        result = _summary(rows[:index])
        for row in table(rows[index:], _HEADER):
            parts = words(row, rows[index].replace(" IP", "_IP"))
            if not parts[0].isdecimal() or not populated(parts[2]):
                raise ValueError(f"Invalid BFD session: {row}")
            session, port, vrf, *rest = parts
            keys = (
                "interface",
                "source_ip",
                "destination_ip",
                "echo",
                "state",
                "protocol",
            )
            data = cells(row, keys, [port, *rest], ports=("interface",))
            insert(
                result["vrfs"].setdefault(vrf, {}), session, cast(Session, data), row
            )
        return result
