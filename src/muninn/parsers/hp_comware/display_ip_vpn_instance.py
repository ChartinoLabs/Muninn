"""Parse HP Comware 'display ip vpn-instance' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated, unwrap_names
from muninn.parsers.hp_comware._comware_fields import insert, lines, number, table
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_comware.display_ip_vpn_instance import (
        DisplayIpVpnInstanceResultWithNulls,
    )


class Instance(TypedDict, total=False):
    """Route distinguisher and creation timestamp."""

    rd: str
    create_time: str


class DisplayIpVpnInstanceResult(TypedDict):
    """Configured VPN instances and printed total."""

    total: NotRequired[int]
    vpn_instances: dict[VrfName, Instance]


_CREATED = re.compile(r"\d+/\d+/\d+\s+\d+:\d+:\d+")
_RD = re.compile(r"[^:\s]+:\d+")


def _instance(row: str) -> tuple[str, Instance]:
    fields = row.split(maxsplit=1)
    if len(fields) != 2:
        raise ValueError(f"Invalid VPN instance: {row}")
    name, rest = fields
    entry = Instance()
    if not _CREATED.fullmatch(rest):
        rd, _, rest = rest.partition(" ")
        if populated(rd):
            if not _RD.fullmatch(rd):
                raise ValueError(f"Invalid route distinguisher: {row}")
            entry["rd"] = rd
    if populated(rest.strip()):
        if not _CREATED.fullmatch(rest.strip()):
            raise ValueError(f"Invalid creation time: {row}")
        entry["create_time"] = rest.strip()
    return name, entry


@register(OS.HP_COMWARE, "display ip vpn-instance")
class DisplayIpVpnInstanceParser(
    BaseParser[DisplayIpVpnInstanceResult, "DisplayIpVpnInstanceResultWithNulls"]
):
    """Parse 'display ip vpn-instance'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VRF, ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> DisplayIpVpnInstanceResult:
        """Parse the output of 'display ip vpn-instance'."""
        rows = lines(output, aligned=True)
        result = DisplayIpVpnInstanceResult(vpn_instances={})
        if total := re.fullmatch(
            r"Total VPN-Instances configured\s*:\s*(\S+)", rows[0].strip()
        ):
            rows.pop(0)
            if populated(total[1]):
                result["total"] = number(total[1], total[0])
        data = table(rows, "VPN-Instance Name RD Create time")
        start = rows[0].index("RD")
        for row in unwrap_names(data):
            if re.match(r"\S+:\d+\s", row[start:]) and not row[start - 1].isspace():
                row = row[:start] + " " + row[start:]
            name, entry = _instance(row)
            insert(result["vpn_instances"], name, entry, row)
        return result
