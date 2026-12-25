"""Parse IOS-XE `show crypto call admission statistics` output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._crypto_stats import counters
from muninn.parsers.iosxe._fhs import report_lines
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_call_admission_statistics import (
        ShowCryptoCallAdmissionStatisticsResultWithNulls,
    )


class SaCount(TypedDict):
    """SA counts by negotiation state."""

    total: NotRequired[int]
    active: NotRequired[int]
    negotiating: NotRequired[int]


class Requests(TypedDict):
    """Request counts by outcome."""

    total: NotRequired[int]
    accepted: NotRequired[int]
    rejected: NotRequired[int]


class RejectedIkeRequests(TypedDict):
    """Rejection counters by cause."""

    total: NotRequired[int]
    rsrc_low: NotRequired[int]
    active_sa_limit: NotRequired[int]
    in_neg_sa_limit: NotRequired[int]


class StrengthRejects(TypedDict):
    """SA strength enforcement rejection counts."""

    incoming: NotRequired[int]
    outgoing: NotRequired[int]


class ShowCryptoCallAdmissionStatisticsResult(TypedDict):
    """IKE and IPsec call admission statistics."""

    system_resource_limit: NotRequired[int]
    max_ike_sas: NotRequired[int]
    max_in_nego: NotRequired[int]
    total_ike_sa_count: NotRequired[SaCount]
    incoming_ike_requests: NotRequired[Requests]
    outgoing_ike_requests: NotRequired[Requests]
    rejected_ike_requests: NotRequired[RejectedIkeRequests]
    ike_packets_dropped_at_dispatch: NotRequired[int]
    max_ipsec_sas: NotRequired[int]
    total_ipsec_sa_count: NotRequired[SaCount]
    incoming_ipsec_requests: NotRequired[Requests]
    outgoing_ipsec_requests: NotRequired[Requests]
    sa_strength_enforcement_rejects: NotRequired[StrengthRejects]
    phase1_5_sas_under_negotiation: NotRequired[int]


_LIMITS = (
    rf"System Resource Limit:\s+{NUMBER}\s+Max IKE SAs:\s+{NUMBER}"
    rf"\s+Max in nego:\s+{NUMBER}"
)
_REJECTED = (
    rf"Rejected IKE Requests:\s+{NUMBER}\s+rsrc low:\s+{NUMBER}"
    rf"\s+Active SA limit:\s+{NUMBER}"
)
_STRENGTH = (
    rf"SA Strength Enforcement Rejects:\s+incoming:\s+{NUMBER}\s+outgoing:\s+{NUMBER}"
)


def _statistics(lines: Lines) -> dict[str, object]:
    result: dict[str, object] = {}
    if limits := lines.take(_LIMITS):
        result.update(
            counters(
                ("system_resource_limit", "max_ike_sas", "max_in_nego"), limits.groups()
            )
        )
    _protocol(lines, result, "IKE")
    if rejected := lines.take(_REJECTED):
        reasons = counters(("total", "rsrc_low", "active_sa_limit"), rejected.groups())
        if (limit := lines.number(r"In-neg SA limit:\s+(.+)")) is not None:
            reasons["in_neg_sa_limit"] = limit
        result["rejected_ike_requests"] = reasons
    if (
        dropped := lines.number(r"IKE packets dropped at dispatch:\s+(.+)")
    ) is not None:
        result["ike_packets_dropped_at_dispatch"] = dropped
    if (maximum := lines.number(r"Max IPSEC SAs:\s+(.+)")) is not None:
        result["max_ipsec_sas"] = maximum
    _protocol(lines, result, "IPSEC")
    if strength := lines.take(_STRENGTH):
        result["sa_strength_enforcement_rejects"] = counters(
            ("incoming", "outgoing"), strength.groups()
        )
    if (phase := lines.number(r"Phase1\.5 SAs under negotiation:\s+(.+)")) is not None:
        result["phase1_5_sas_under_negotiation"] = phase
    lines.finish()
    if not result:
        raise ValueError("Missing crypto call admission statistics")
    return result


def _protocol(lines: Lines, result: dict[str, object], protocol: str) -> None:
    if row := lines.take(
        rf"Total {protocol} SA Count:\s+{NUMBER}\s+active:\s+{NUMBER}"
        rf"\s+negotiating:\s+{NUMBER}"
    ):
        result[f"total_{protocol.lower()}_sa_count"] = counters(
            ("total", "active", "negotiating"), row.groups()
        )
    for direction in ("Incoming", "Outgoing"):
        if row := lines.take(
            rf"{direction} {protocol} Requests:\s+{NUMBER}\s+accepted:\s+{NUMBER}"
            rf"\s+rejected:\s+{NUMBER}"
        ):
            result[f"{direction.lower()}_{protocol.lower()}_requests"] = counters(
                ("total", "accepted", "rejected"), row.groups()
            )


@register(OS.CISCO_IOSXE, "show crypto call admission statistics")
class ShowCryptoCallAdmissionStatisticsParser(
    BaseParser[
        ShowCryptoCallAdmissionStatisticsResult,
        "ShowCryptoCallAdmissionStatisticsResultWithNulls",
    ]
):
    """Read show crypto call admission statistics output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoCallAdmissionStatisticsResult:
        """Parse the CLI output."""
        lines = report_lines(output, cls.command)
        lines.expect("-+")
        lines.expect("Crypto Call Admission Control Statistics")
        lines.expect("-+")
        return cast(ShowCryptoCallAdmissionStatisticsResult, _statistics(lines))
