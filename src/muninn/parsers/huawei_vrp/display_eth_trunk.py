"""Parse Huawei VRP 'display eth-trunk' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_vrp._trunk_ports import PORT_HEADERS, TrunkPort, add_port
from muninn.parsers.huawei_vrp._vrp_fields import (
    blocks,
    fields,
    insert,
    interface,
    lines,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_eth_trunk import DisplayEthTrunkResultWithNulls


class Trunk(TypedDict, total=False):
    """Local state, members and partner information for a trunk."""

    working_mode: str
    hash_arithmetic: str
    least_active_linknumber: int
    max_bandwidth_affected_linknumber: int
    max_active_linknumber: int
    operate_status: str
    up_ports: int
    lag_id: str
    preempt_delay: str
    system_priority: int
    system_id: str
    ports: dict[InterfaceName, TrunkPort]
    partner_ports: dict[InterfaceName, TrunkPort]


class DisplayEthTrunkResult(TypedDict):
    """Trunk state by aggregated interface."""

    trunks: dict[InterfaceName, Trunk]


_LABELS = {
    "WorkingMode": "working_mode",
    "Hash arithmetic": "hash_arithmetic",
    "Least Active-linknumber": "least_active_linknumber",
    "Max Bandwidth-affected-linknumber": "max_bandwidth_affected_linknumber",
    "Max Active-linknumber": "max_active_linknumber",
    "Operate status": "operate_status",
    "Number Of Up Port In Trunk": "up_ports",
    "LAG ID": "lag_id",
    "Preempt Delay": "preempt_delay",
    "System Priority": "system_priority",
    "System ID": "system_id",
}
_NUMBERS = (
    "least_active_linknumber",
    "max_bandwidth_affected_linknumber",
    "max_active_linknumber",
    "up_ports",
    "system_priority",
)


_FIELD_BREAK = re.compile(
    r"\s{2,}(?=[\w -]+:)|\s+(?=(?:" + "|".join(map(re.escape, _LABELS)) + r"):)"
)


def _trunk(rows: list[str]) -> Trunk:
    details: list[str] = []
    local: dict[str, TrunkPort] = {}
    partner: dict[str, TrunkPort] = {}
    ports = local
    columns = None
    for line in rows:
        heading = " ".join(line.split())
        if line == "Partner:":
            columns = None
        elif heading in PORT_HEADERS:
            columns = line
            ports = partner if "system_id" in PORT_HEADERS[heading] else local
        elif columns:
            add_port(ports, columns, line)
        elif line != "Local:":
            details.extend(_FIELD_BREAK.split(line))
    trunk = cast(Trunk, fields(details, _LABELS, numbers=_NUMBERS))
    if local:
        trunk["ports"] = local
    if partner:
        trunk["partner_ports"] = partner
    if not trunk:
        raise ValueError("Missing trunk information")
    return trunk


@register(OS.HUAWEI_VRP, "display eth-trunk")
class DisplayEthTrunkParser(
    BaseParser[DisplayEthTrunkResult, "DisplayEthTrunkResultWithNulls"]
):
    """Parse 'display eth-trunk'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.LAG}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayEthTrunkResult:
        """Read the reported eth trunk data."""
        trunks: dict[str, Trunk] = {}
        header = re.compile(r"(\S+)'s state information is:")
        for match, rows in blocks(lines(output, wrap_ports=True), header):
            insert(trunks, interface(match[1]), _trunk(rows), match[0])
        return {"trunks": trunks}
