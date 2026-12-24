"""Parse IOS-XE show mpls traffic-eng tunnels brief."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._mpls import MplsLines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_traffic_eng_tunnels_brief import (
        ShowMplsTrafficEngTunnelsBriefResultWithNulls,
    )


TunnelName = Annotated[str, SchemaDoc("Tunnel name.")]
DestinationAddress = Annotated[str, SchemaDoc("Destination IP address.")]


class PeriodicTimer(TypedDict):
    """Periodic operation interval and time to next run."""

    interval_seconds: int
    next_in_seconds: int


class AutoTunnel(TypedDict):
    """Point-to-point auto-tunnel configuration."""

    status: str
    count: int
    id_range: str


class SignallingSummary(TypedDict):
    """Signalling processes, timers, and segment routing label limits."""

    lsp_tunnels_process: str
    passive_lsp_listener: str
    rsvp_process: str
    forwarding: str
    auto_tunnel_p2p: AutoTunnel
    periodic_reoptimization: PeriodicTimer
    periodic_frr_promotion: str
    periodic_auto_bw_collection: PeriodicTimer
    sr_max_primary_path_labels: int
    sr_max_repair_path_labels: int


class Tunnel(TypedDict):
    """Interfaces and state of a P2P tunnel."""

    up_interface: NotRequired[str]
    down_interface: NotRequired[str]
    state: str
    prot: str


class Count(TypedDict):
    """Displayed and total entries for a tunnel role."""

    displayed: int
    total: int


class Counts(TypedDict):
    """Reported counts by role."""

    heads: Count
    midpoints: Count
    tails: Count


class ShowMplsTrafficEngTunnelsBriefResult(TypedDict):
    """Signalling summary, P2P table, and tunnel counts."""

    signalling_summary: SignallingSummary
    p2p_tunnels: dict[TunnelName, dict[DestinationAddress, Tunnel]]
    p2p_counts: Counts
    p2mp_heads: Count
    p2mp_sub_lsps_displayed: int
    p2mp_sub_lsp_counts: Counts


_TIMER = r"\s+every (\d+) seconds, next in (\d+) seconds"
_COUNT = r"(\d+) \(of (\d+)\)"
_ROW = (
    rf"(\S+)\s+({IPV4_ADDRESS})\s+(-|unknown|{INTERFACE_NAME})\s+"
    rf"(-|unknown|{INTERFACE_NAME})\s+(\w+)/(\w+)"
)


def _timer(lines: MplsLines, name: str) -> PeriodicTimer:
    row = lines.take(name + _TIMER)
    return PeriodicTimer(interval_seconds=int(row[1]), next_in_seconds=int(row[2]))


def _summary(lines: MplsLines) -> SignallingSummary:
    lines.take("Signalling Summary:")
    lsp = lines.take(r"LSP Tunnels Process:\s+(.+)")
    listener = lines.take(r"Passive LSP Listener:\s+(.+)")
    rsvp = lines.take(r"RSVP Process:\s+(.+)")
    forwarding = lines.take(r"Forwarding:\s+(.+)")
    lines.take("auto-tunnel:")
    auto = lines.take(r"p2p\s+(\w+) \((\d+)\), id-range:(\d+-\d+)")
    reopt = _timer(lines, "Periodic reoptimization:")
    frr = lines.take(r"Periodic FRR Promotion:\s+(.+)")
    bandwidth = _timer(lines, "Periodic auto-bw collection:")
    labels = lines.take(
        r"SR tunnel max label push:\s+(\d+) primary path labels "
        r"\((\d+) repair path labels\)"
    )
    return SignallingSummary(
        lsp_tunnels_process=lsp[1],
        passive_lsp_listener=listener[1],
        rsvp_process=rsvp[1],
        forwarding=forwarding[1],
        auto_tunnel_p2p=AutoTunnel(
            status=auto[1], count=int(auto[2]), id_range=auto[3]
        ),
        periodic_reoptimization=reopt,
        periodic_frr_promotion=frr[1],
        periodic_auto_bw_collection=bandwidth,
        sr_max_primary_path_labels=int(labels[1]),
        sr_max_repair_path_labels=int(labels[2]),
    )


def _tunnels(lines: MplsLines) -> dict[TunnelName, dict[DestinationAddress, Tunnel]]:
    lines.take("P2P TUNNELS/LSPs:")
    tunnels: dict[TunnelName, dict[DestinationAddress, Tunnel]] = {}
    if lines.accept(r"TUNNEL NAME\s+DESTINATION\s+UP IF\s+DOWN IF\s+STATE/PROT"):
        while row := lines.accept(_ROW):
            destinations = tunnels.setdefault(row[1], {})
            if row[2] in destinations:
                raise ValueError(f"Duplicate tunnel: {row[0]}")
            tunnel = Tunnel(state=row[5], prot=row[6])
            if row[3] not in {"-", "unknown"}:
                tunnel["up_interface"] = canonical_interface_name(
                    row[3], os=OS.CISCO_IOSXE
                )
            if row[4] not in {"-", "unknown"}:
                tunnel["down_interface"] = canonical_interface_name(
                    row[4], os=OS.CISCO_IOSXE
                )
            destinations[row[2]] = tunnel
    return tunnels


def _counts(lines: MplsLines, prefix: str) -> Counts:
    row = lines.take(prefix + rf"{_COUNT} heads, {_COUNT} midpoints, {_COUNT} tails")
    return Counts(
        heads=Count(displayed=int(row[1]), total=int(row[2])),
        midpoints=Count(displayed=int(row[3]), total=int(row[4])),
        tails=Count(displayed=int(row[5]), total=int(row[6])),
    )


@register(OS.CISCO_IOSXE, "show mpls traffic-eng tunnels brief")
class ShowMplsTrafficEngTunnelsBriefParser(
    BaseParser[
        ShowMplsTrafficEngTunnelsBriefResult,
        "ShowMplsTrafficEngTunnelsBriefResultWithNulls",
    ]
):
    """Parse the signalling summary and tunnel tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsTrafficEngTunnelsBriefResult:
        """Read the P2P and P2MP sections including explicit zero counts."""
        lines = MplsLines(output)
        summary = _summary(lines)
        tunnels = _tunnels(lines)
        counts = _counts(lines, "Displayed ")
        lines.take("P2MP TUNNELS:")
        heads = lines.take(rf"Displayed {_COUNT} P2MP heads")
        lines.take("P2MP SUB-LSPS:")
        displayed = lines.take(r"Displayed (\d+) P2MP sub-LSPs:")
        sub_counts = _counts(lines, "")
        if lines.line:
            raise ValueError(f"Unexpected tunnel row: {lines.line}")
        return ShowMplsTrafficEngTunnelsBriefResult(
            signalling_summary=summary,
            p2p_tunnels=tunnels,
            p2p_counts=counts,
            p2mp_heads=Count(displayed=int(heads[1]), total=int(heads[2])),
            p2mp_sub_lsps_displayed=int(displayed[1]),
            p2mp_sub_lsp_counts=sub_counts,
        )
