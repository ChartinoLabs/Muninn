"""Parse Extreme EXOS 'show vlan' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import unwrap_names
from muninn.parsers.extreme_exos._exos_fields import (
    fields,
    heading,
    insert,
    lines,
    table,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import VlanId, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.extreme_exos.show_vlan import ShowVlanResultWithNulls


class Vlan(TypedDict):
    """Protocol address, flags, and port membership."""

    name: str
    protocol_address: NotRequired[str]
    flags: NotRequired[str]
    protocol: str
    active_ports: NotRequired[int]
    total_ports: NotRequired[int]


class ShowVlanResult(TypedDict):
    """VLANs by virtual router and VID."""

    untagged_ports_auto_move: str
    virtual_routers: dict[VrfName, dict[VlanId, Vlan]]
    total_vlans: int


_ROW = re.compile(
    rf"(\S+)\s+(\d+)\s+(?:({IPV4_ADDRESS})\s*/(\d+)\s+)?"
    r"(\S+)\s+(\S+)\s+(\S+)\s*/\s*(\S+)\s+(\S+)"
)


def _vlan(row: str) -> tuple[str, str, Vlan]:
    match = _ROW.fullmatch(row)
    if not match:
        raise ValueError(f"Invalid VLAN row: {row}")
    name, vid, address, mask, flags, protocol, active, total, vr = match.groups()
    entry = cast(
        Vlan,
        fields(
            row,
            {"active_ports": active, "total_ports": total},
            numbers=("active_ports", "total_ports"),
        ),
    )
    entry["name"] = name
    entry["protocol"] = protocol
    if address:
        entry["protocol_address"] = f"{address}/{mask}"
    elif len(flags) == 47:
        # The 20-column Protocol Addr dash fill touches the 27 flag positions.
        flags = flags.removeprefix("-" * 20)
    if flags.strip("-"):
        entry["flags"] = flags
    return vr, vid, entry


@register(OS.EXTREME_EXOS, "show vlan")
class ShowVlanParser(BaseParser[ShowVlanResult, "ShowVlanResultWithNulls"]):
    """Parse 'show vlan'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VLAN, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVlanResult:
        """Parse the output of 'show vlan'."""
        rows = lines(output)
        if len(rows) < 7 or not re.fullmatch("-+", rows[1]):
            raise ValueError(f"Missing VLAN header: {rows[:2]}")
        mode = re.fullmatch(r"Untagged ports auto-move:\s+(.+)", rows[0])
        data, tail = table(
            heading(
                rows[2:],
                "Name VID Protocol Addr Flags Proto Ports Virtual",
                "Active router",
                "/Total",
            ),
            "-+",
        )
        if (
            not mode
            or not tail
            or not (
                total := re.fullmatch(
                    r"Total number of VLAN\(s\)\s*:\s*(\d+)", tail[-1]
                )
            )
        ):
            raise ValueError(f"Invalid VLAN summary: {rows[0]}, {tail[-1:] or data}")
        for line in tail[:-1]:
            if not re.match(r"(?:Flags :\s+|\s+)\(\w\) ", line):
                raise ValueError(f"Invalid VLAN legend: {line}")
        routers: dict[str, dict[str, Vlan]] = {}
        for row in unwrap_names(data):
            vr, vid, entry = _vlan(row)
            insert(routers.setdefault(vr, {}), vid, entry, row)
        return {
            "untagged_ports_auto_move": mode[1],
            "virtual_routers": routers,
            "total_vlans": int(total[1]),
        }
