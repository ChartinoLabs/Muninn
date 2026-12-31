"""Parse HP ProCurve 'show interfaces brief' output."""

from typing import TYPE_CHECKING, ClassVar, Required, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_procurve._procurve_fields import (
    insert,
    lines,
    number,
    port,
    split_at,
    table,
    trunk,
    yes_no,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_procurve.show_interfaces_brief import (
        ShowInterfacesBriefResultWithNulls,
    )


class PortStatus(TypedDict, total=False):
    """Link state, port settings, and annotations from the legends."""

    trunk: str
    port_marker: str
    type: str
    intrusion_alert: bool
    enabled: bool
    status: Required[str]
    mode: str
    mode_overridden_by_radius: bool
    mdi_mode: str
    flow_control: str
    bcast_limit: int


class ShowInterfacesBriefResult(TypedDict):
    """Port status by port."""

    interfaces: dict[InterfaceName, PortStatus]


_HEADER = "Port Type | Alert Enabled Status Mode Mode Ctrl"
_RADIUS = "Note: * indicates values dynamically overridden by RADIUS."
_TRANSCEIVER = r"\* third-party transceiver"


def _entry(row: str, cells: list[str]) -> PortStatus:
    kind, alert, enabled, status, mode, mdi, flow, *limit = cells
    if not populated(status):
        raise ValueError(f"Missing status: {row}")
    entry = PortStatus(status=status)
    if populated(kind):
        entry["type"] = kind
    if populated(alert):
        entry["intrusion_alert"] = yes_no(alert, row)
    if populated(enabled):
        entry["enabled"] = yes_no(enabled, row)
    if populated(mode) and mode != ".":
        entry["mode"] = mode.removesuffix("*")
        if mode.endswith("*"):
            entry["mode_overridden_by_radius"] = True
    if populated(mdi) and mdi != "NA":
        entry["mdi_mode"] = mdi
    if populated(flow):
        entry["flow_control"] = flow
    if limit and populated(limit[0]):
        entry["bcast_limit"] = number(limit[0], row)
    return entry


@register(OS.HP_PROCURVE, "show interfaces brief")
class ShowInterfacesBriefParser(
    BaseParser[ShowInterfacesBriefResult, "ShowInterfacesBriefResultWithNulls"]
):
    """Parse 'show interfaces brief'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesBriefResult:
        """Read the output of 'show interfaces brief'."""
        rows = lines(output, cls.command, "Status and Counters - Port Status")
        result = ShowInterfacesBriefResult(interfaces={})
        if rows[0].strip() == _RADIUS:
            rows.pop(0)
        rows, footer = split_at(rows, _TRANSCEIVER)
        if len(footer) > 1:
            raise ValueError(f"Unexpected row after legend: {footer[1]}")
        for row, cells in table(
            rows,
            f"| Intrusion MDI Flow {_HEADER}",
            f"| Intrusion MDI Flow Bcast {_HEADER} Limit",
        ):
            name = port(cells[0].removesuffix("*"), row)
            entry = _entry(row, cells[1:])
            if cells[0].endswith("*"):
                entry["port_marker"] = "*"
            if group := trunk(name):
                entry["trunk"] = group
            insert(result["interfaces"], name, entry, row)
        return result
