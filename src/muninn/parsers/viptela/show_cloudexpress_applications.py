"""Parse CloudExpress application exits on Viptela OS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._sdwan import insert, read_cells, read_row
from muninn.parsers.iosxe._sdwan_tables import table
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from .show_ip_route import VpnId

if TYPE_CHECKING:
    from muninn.nulls.viptela.show_cloudexpress_applications import (
        ShowCloudexpressApplicationsResultWithNulls,
    )

Application = Annotated[str, SchemaDoc("CloudExpress application name.")]


class ApplicationExit(TypedDict):
    """Exit information and performance measurements."""

    exit_type: str
    gateway_system_ip: NotRequired[str]
    interface: NotRequired[str]
    latency: NotRequired[int]
    loss: NotRequired[int]
    local_color: NotRequired[str]
    remote_color: NotRequired[str]


class ShowCloudexpressApplicationsResult(TypedDict):
    """Application exits by VPN and application name."""

    vpns: dict[VpnId, dict[Application, ApplicationExit]]


_FIELDS = {
    "gateway_system_ip": "token",
    "interface": "token",
    "latency": "number",
    "loss": "number",
    "local_color": "token",
    "remote_color": "token",
}


@register(OS.CISCO_VIPTELA, "show cloudexpress applications")
class ShowCloudexpressApplicationsParser(
    BaseParser[
        ShowCloudexpressApplicationsResult,
        "ShowCloudexpressApplicationsResultWithNulls",
    ]
):
    """Read the CloudExpress application table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowCloudexpressApplicationsResult:
        """Keep latency and loss in their printed units."""
        header, rows = table(
            output, "VPN APPLICATION TYPE SYSTEM IP INTERFACE LATENCY LOSS COLOR COLOR"
        )
        result = ShowCloudexpressApplicationsResult(vpns={})
        while rows:
            rows[0] = rows[0].strip()
            row = read_row(rows, r"(\d+)\s+(\S+)\s+(\S+)\s+(?P<cells>.+)")
            entry = cast(ApplicationExit, read_cells(row, header.strip(), _FIELDS))
            entry["exit_type"] = row[3]
            if "interface" in entry:
                entry["interface"] = canonical_interface_name(
                    entry["interface"], os=OS.CISCO_VIPTELA
                )
            insert(result["vpns"].setdefault(row[1], {}), row[2], entry, row[0])
        return result
