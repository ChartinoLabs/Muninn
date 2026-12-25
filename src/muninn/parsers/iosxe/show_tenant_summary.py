"""Parse show tenant-summary on IOS-XE."""

from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines
from ._sdwan import read_properties, read_row
from ._sdwan_tables import cells, missing, number

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_tenant_summary import ShowTenantSummaryResultWithNulls


TenantName = Annotated[str, SchemaDoc("Tenant name.")]


class Tenant(TypedDict):
    """Tenant and VPN identifiers."""

    id: NotRequired[int]
    vpn_id: NotRequired[int]


class ShowTenantSummaryResult(TypedDict):
    """Tenant limits and active tenants by name."""

    max_tenants: NotRequired[int]
    num_active_tenants: NotRequired[int]
    tenants: dict[TenantName, Tenant]


@register(OS.CISCO_IOSXE, "show tenant-summary")
class ShowTenantSummaryParser(
    BaseParser[ShowTenantSummaryResult, "ShowTenantSummaryResultWithNulls"]
):
    """Parse show tenant-summary output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowTenantSummaryResult:
        """Read the CLI records and reject unexpected rows."""
        rows = deque(cli_lines(output))
        limits = deque()
        while rows and rows[0].startswith("tenant-summary "):
            limits.append(rows.popleft().removeprefix("tenant-summary "))
        values = read_properties(
            limits, {"max-tenants": "number", "num-active-tenants": "number"}
        )
        if limits:
            raise ValueError(f"Invalid tenant-summary {limits[0]}")
        result = cast(ShowTenantSummaryResult, values)
        result["tenants"] = {}
        read_row(rows, r"TENANT\s+TENANT")
        header = read_row(rows, r"TENANT NAME\s+ID\s+VPN ID")
        read_row(rows, r"-{3,}")
        while rows:
            line = rows.popleft()
            name, tid, vpn = cells(line, header[0])
            if not name or not (tid or vpn):
                raise ValueError(f"Invalid tenant row: {line}")
            entry = Tenant()
            if not missing(tid):
                entry["id"] = number(tid, line)
            if not missing(vpn):
                entry["vpn_id"] = number(vpn, line)
            add(result["tenants"], name, entry, line)
        if not result["tenants"] and result.get("num_active_tenants") != 0:
            raise ValueError("Missing active tenants")
        return result
