"""Parse show sdwan policy app-route-policy-filter on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import add
from ._sdwan_tables import (
    CounterName,
    PolicyCounter,
    PolicyName,
    VpnList,
    cells,
    policy_counter,
    table,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_policy_app_route_policy_filter import (
        ShowSdwanPolicyAppRoutePolicyFilterResultWithNulls,
    )


class ShowSdwanPolicyAppRoutePolicyFilterResult(TypedDict):
    """Counters keyed by policy, VPN list, and counter name."""

    policies: dict[PolicyName, dict[VpnList, dict[CounterName, PolicyCounter]]]


@register(OS.CISCO_IOSXE, "show sdwan policy app-route-policy-filter")
class ShowSdwanPolicyAppRoutePolicyFilterParser(
    BaseParser[
        ShowSdwanPolicyAppRoutePolicyFilterResult,
        "ShowSdwanPolicyAppRoutePolicyFilterResultWithNulls",
    ]
):
    """Parse show sdwan policy app-route-policy-filter output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanPolicyAppRoutePolicyFilterResult:
        """Read the CLI records and reject unexpected rows."""
        header, rows = table(output, "NAME NAME COUNTER NAME PACKETS BYTES")
        result = ShowSdwanPolicyAppRoutePolicyFilterResult(policies={})
        policy = None
        counters = None
        while rows:
            line = rows.popleft()
            name, vpn, key, packets, octets = cells(line, header)
            if name:
                policy = result["policies"].setdefault(name, {})
                counters = None
            if vpn and policy is not None:
                counters = policy.setdefault(vpn, {})
            if counters is None or not key:
                raise ValueError(f"Missing policy, VPN list or counter: {line}")
            add(counters, key, policy_counter(packets, octets, line), line)
        return result
