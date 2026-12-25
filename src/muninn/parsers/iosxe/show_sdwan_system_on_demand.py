"""Parse show sdwan system on-demand on IOS-XE."""

from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS, IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines
from ._sdwan import read_row
from ._sdwan_tables import missing, number
from ._security import table_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_system_on_demand import (
        ShowSdwanSystemOnDemandResultWithNulls,
    )


SystemIp = Annotated[str, SchemaDoc("System IP address.")]


class System(TypedDict):
    """Site and on-demand status with the timeout in its printed unit."""

    site_id: NotRequired[int]
    on_demand: str
    status: NotRequired[str]
    idle_timeout_cfg_minutes: NotRequired[int]
    idle_timeout_expiry_seconds: NotRequired[int]


class ShowSdwanSystemOnDemandResult(TypedDict):
    """On-demand systems by system IP."""

    systems: dict[SystemIp, System]


@register(
    OS.CISCO_IOSXE,
    r"show sdwan system on-demand remote-system system-ip "
    rf"(?P<system_ip>{IPV4_ADDRESS})",
    doc_template="show sdwan system on-demand remote-system system-ip <system-ip>",
)
@register(OS.CISCO_IOSXE, "show sdwan system on-demand remote-system")
@register(OS.CISCO_IOSXE, "show sdwan system on-demand")
class ShowSdwanSystemOnDemandParser(
    BaseParser[ShowSdwanSystemOnDemandResult, "ShowSdwanSystemOnDemandResultWithNulls"]
):
    """Parse show sdwan system on-demand output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanSystemOnDemandResult:
        """Read the CLI records and reject unexpected rows."""
        rows = deque(cli_lines(output))
        header = read_row(
            rows,
            r"SITE-ID\s+SYSTEM-IP\s+ON-DEMAND\s+STATUS"
            r"\s+IDLE-TIMEOUT-(CFG\(min\)|EXPIRY\(sec\))",
        )
        read_row(rows, r"-{3,}")
        result = ShowSdwanSystemOnDemandResult(systems={})
        while rows:
            line = rows.popleft()
            site, ip, demand, status, timeout = table_fields(line, header[0])
            if not IPV4_ADDRESS_RE.fullmatch(ip) or not demand:
                raise ValueError(f"Invalid on-demand row: {line}")
            entry = System(on_demand=demand)
            if not missing(site):
                entry["site_id"] = number(site, line)
            if not missing(status):
                entry["status"] = status
            if not missing(timeout):
                if header[1] == "CFG(min)":
                    entry["idle_timeout_cfg_minutes"] = number(timeout, line)
                else:
                    entry["idle_timeout_expiry_seconds"] = number(timeout, line)
            add(result["systems"], ip, entry, line)
        if not result["systems"]:
            raise ValueError("Missing on-demand systems")
        return result
