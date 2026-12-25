"""Parse show sdwan policy data-policy-filter on IOS-XE."""

from collections import deque
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import add, cli_lines
from ._sdwan import read_properties, read_row
from ._sdwan_tables import (
    CounterName,
    PolicyCounter,
    PolicyName,
    VpnList,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_policy_data_policy_filter import (
        ShowSdwanPolicyDataPolicyFilterResultWithNulls,
    )


class ShowSdwanPolicyDataPolicyFilterResult(TypedDict):
    """Counters keyed by policy, VPN list, and counter name."""

    policies: dict[PolicyName, dict[VpnList, dict[CounterName, PolicyCounter]]]


def _counters(rows: deque[str]) -> dict[str, PolicyCounter]:
    counters: dict[str, PolicyCounter] = {}
    while rows and rows[0].startswith("data-policy-counter "):
        header = read_row(rows, r"data-policy-counter\s+(\S+)")
        entry = cast(
            PolicyCounter,
            read_properties(rows, {"packets": "number", "bytes": "number"}),
        )
        add(counters, header[1], entry, header[0])
    return counters


@register(
    OS.CISCO_IOSXE,
    r"show sdwan policy data-policy-filter (?P<policy>[^\s|]+)",
    doc_template="show sdwan policy data-policy-filter <policy>",
)
@register(OS.CISCO_IOSXE, "show sdwan policy data-policy-filter")
class ShowSdwanPolicyDataPolicyFilterParser(
    BaseParser[
        ShowSdwanPolicyDataPolicyFilterResult,
        "ShowSdwanPolicyDataPolicyFilterResultWithNulls",
    ]
):
    """Parse show sdwan policy data-policy-filter output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanPolicyDataPolicyFilterResult:
        """Read the CLI records and reject unexpected rows."""
        rows = deque(cli_lines(output))
        result = ShowSdwanPolicyDataPolicyFilterResult(policies={})
        while rows:
            header = read_row(rows, r"data-policy-filter\s+(\S+)")
            lists: dict[str, dict[str, PolicyCounter]] = {}
            while rows and rows[0].startswith("data-policy-vpnlist "):
                vpn = read_row(rows, r"data-policy-vpnlist\s+(\S+)")
                add(lists, vpn[1], _counters(rows), vpn[0])
            add(result["policies"], header[1], lists, header[0])
        if not result["policies"]:
            raise ValueError("Missing data policy")
        return result
