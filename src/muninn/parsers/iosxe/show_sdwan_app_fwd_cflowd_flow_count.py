"""Parse show sdwan app-fwd cflowd flow-count on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fhs import NUMBER
from ._fields import add
from ._sdwan import read_row
from ._sdwan_tables import table_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_app_fwd_cflowd_flow_count import (
        ShowSdwanAppFwdCflowdFlowCountResultWithNulls,
    )


VpnId = Annotated[str, SchemaDoc("VPN identifier, including * for all VPNs.")]


class FlowCount(TypedDict):
    """The count may be unavailable even when the VPN is listed."""

    count: NotRequired[int]


class ShowSdwanAppFwdCflowdFlowCountResult(TypedDict):
    """Flow count keyed by the printed VPN."""

    vpns: dict[VpnId, FlowCount]


@register(OS.CISCO_IOSXE, "show sdwan app-fwd cflowd flow-count")
class ShowSdwanAppFwdCflowdFlowCountParser(
    BaseParser[
        ShowSdwanAppFwdCflowdFlowCountResult,
        "ShowSdwanAppFwdCflowdFlowCountResultWithNulls",
    ]
):
    """Parse show sdwan app-fwd cflowd flow-count output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanAppFwdCflowdFlowCountResult:
        """Read the CLI records and reject unexpected rows."""
        rows = table_rows(output, "VPN COUNT")
        result = ShowSdwanAppFwdCflowdFlowCountResult(vpns={})
        while rows:
            row = read_row(rows, rf"(\d+|\*)\s+({NUMBER})")
            entry = FlowCount()
            if row[2].isdecimal():
                entry["count"] = int(row[2])
            add(result["vpns"], row[1], entry, row[0])
        return result
