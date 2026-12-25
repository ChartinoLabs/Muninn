"""Parse IOS-XE show mpls ldp parameters."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._mpls import NUMBER, MplsLines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_ldp_parameters import (
        ShowMplsLdpParametersResultWithNulls,
    )


class DiscoveryHello(TypedDict):
    """LDP discovery hello timers."""

    holdtime_seconds: NotRequired[int]
    interval_seconds: NotRequired[int]


class ShowMplsLdpParametersResult(TypedDict):
    """Feature set, protocol, and timer settings."""

    feature_set_manager_state: str
    features: list[str]
    protocol_version: NotRequired[int]
    session_hold_time_seconds: NotRequired[int]
    keep_alive_interval_seconds: NotRequired[int]
    discovery_hello: DiscoveryHello
    discovery_targeted_hello: DiscoveryHello
    downstream_on_demand_max_hop_count: NotRequired[int]
    targeted_sessions_protocol: str
    initial_backoff_seconds: NotRequired[int]
    maximum_backoff_seconds: NotRequired[int]
    loop_detection: str
    nsr: NotRequired[str]


def _hello(lines: MplsLines, name: str) -> DiscoveryHello:
    row = lines.take(name + rf": holdtime: {NUMBER} sec; interval: {NUMBER} sec")
    hello = DiscoveryHello()
    if row[1]:
        hello["holdtime_seconds"] = int(row[1])
    if row[2]:
        hello["interval_seconds"] = int(row[2])
    return hello


def _features(lines: MplsLines) -> list[str]:
    indent = len(lines.raw) - len(lines.line)
    lines.take("LDP features:")
    features: list[str] = []
    while len(lines.raw) - len(lines.line) > indent:
        row = lines.take(r"[\w-]+")[0]
        if row in features:
            raise ValueError(f"Duplicate LDP feature: {row}")
        features.append(row)
    return features


@register(OS.CISCO_IOSXE, "show mpls ldp parameters")
class ShowMplsLdpParametersParser(
    BaseParser[ShowMplsLdpParametersResult, "ShowMplsLdpParametersResultWithNulls"]
):
    """Parse LDP features, timers, and session settings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsLdpParametersResult:
        """Read LDP features, timers, and session settings."""
        lines = MplsLines(output)
        state = lines.take(r"LDP Feature Set Manager: State (.+)")
        features = _features(lines)
        version = lines.take(rf"Protocol version: {NUMBER}")
        session = lines.take(
            rf"Session hold time: {NUMBER} sec; keep alive interval: {NUMBER} sec"
        )
        hello = _hello(lines, "Discovery hello")
        targeted = _hello(lines, "Discovery targeted hello")
        hops = lines.take(rf"Downstream on Demand max hop count: {NUMBER}")
        protocol = lines.take(r"(\S+) for targeted sessions")
        backoff = lines.take(rf"LDP initial/maximum backoff: {NUMBER}/{NUMBER} sec")
        loop = lines.take(r"LDP loop detection: (.+)")
        nsr = lines.accept(r"LDP NSR: (.+)")
        lines.finish()
        result = ShowMplsLdpParametersResult(
            feature_set_manager_state=state[1],
            features=features,
            discovery_hello=hello,
            discovery_targeted_hello=targeted,
            targeted_sessions_protocol=protocol[1],
            loop_detection=loop[1],
        )
        if version[1]:
            result["protocol_version"] = int(version[1])
        if session[1]:
            result["session_hold_time_seconds"] = int(session[1])
        if session[2]:
            result["keep_alive_interval_seconds"] = int(session[2])
        if hops[1]:
            result["downstream_on_demand_max_hop_count"] = int(hops[1])
        if backoff[1]:
            result["initial_backoff_seconds"] = int(backoff[1])
        if backoff[2]:
            result["maximum_backoff_seconds"] = int(backoff[2])
        if nsr:
            result["nsr"] = nsr[1]
        return result
