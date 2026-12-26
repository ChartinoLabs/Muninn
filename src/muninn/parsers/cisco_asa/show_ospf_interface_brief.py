"""Parse Cisco ASA ``show ospf interface brief``."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import unwrap_names
from muninn.parsers.cisco_asa._cli import cli_lines, counters
from muninn.parsers.iosxe._columns import MISSING, NUMBER, is_unset
from muninn.parsers.iosxe._fields import CELL, add, sparse_row
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AreaId, InterfaceName, OspfProcessId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_ospf_interface_brief import (
        ShowOspfInterfaceBriefResultWithNulls,
    )


class OspfInterface(TypedDict, total=False):
    """OSPF interface addressing, cost, and adjacency counts."""

    ip_address: str
    subnet_mask: str
    cost: int
    state: str
    neighbors_full: int
    neighbors_count: int


class ShowOspfInterfaceBriefResult(TypedDict):
    """Interfaces grouped by OSPF process and area."""

    processes: dict[OspfProcessId, dict[AreaId, dict[InterfaceName, OspfInterface]]]


_ROW = re.compile(
    rf"(\S+)\s+(\d+)\s+([^\s/]+)\s+(?:({IPV4_ADDRESS})/({IPV4_ADDRESS})|{MISSING})"
    rf"(?:\s+({NUMBER}))?(?:\s+((?!{NUMBER}/{NUMBER}$){CELL}))?"
    rf"(?:\s+(?:({NUMBER})/({NUMBER})|{MISSING}))?"
)


@register(OS.CISCO_ASA, "show ospf interface brief")
class ShowOspfInterfaceBriefParser(
    BaseParser[ShowOspfInterfaceBriefResult, "ShowOspfInterfaceBriefResultWithNulls"]
):
    """Parser for Cisco ASA ``show ospf interface brief``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfInterfaceBriefResult:
        """Parse ``show ospf interface brief`` CLI output."""
        result = ShowOspfInterfaceBriefResult(processes={})
        pid = 0
        gaps = ()
        for raw in unwrap_names(cli_lines(output, aligned=True)):
            line = raw.strip()
            if (
                line.split()
                == "Interface PID Area IP Address/Mask Cost State Nbrs F/C".split()
            ):
                pid = line.index("PID")
                gaps = (line.index("IP Address") - 1, line.index("Cost") - 1)
                continue
            m = _ROW.fullmatch(sparse_row(line, gaps))
            if not m and pid and line[pid : pid + 1].isdigit():
                m = _ROW.fullmatch(line[:pid] + " " + line[pid:])
            if not m:
                raise ValueError(f"Invalid OSPF interface: {line}")
            interfaces = result["processes"].setdefault(m[2], {}).setdefault(m[3], {})
            entry = OspfInterface()
            if m[4]:
                entry.update(ip_address=m[4], subnet_mask=m[5])
            if m[7] and not is_unset(m[7]):
                entry["state"] = m[7]
            cast(dict, entry).update(
                counters(
                    ("cost", "neighbors_full", "neighbors_count"), m[6], m[8], m[9]
                )
            )
            add(interfaces, canonical_interface_name(m[1], os=cls.os), entry, line)
        if not result["processes"]:
            raise ValueError("No OSPF interfaces")
        return result
