"""Parse IOS-XE 'show ethernet cfm maintenance-points remote detail' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.tags import ParserTag

from ._timing import (
    Fields,
    add,
    blocks,
    counts,
    flag,
    interface,
    lines,
    present,
    read_field,
)
from .show_ethernet_cfm_statistics import DomainName, MaName, Mpid

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ethernet_cfm_maintenance_points_remote_detail import (
        ShowEthernetCfmMaintenancePointsRemoteDetailResultWithNulls,
    )


class IncomingPort(TypedDict):
    """Incoming interface and optional Ethernet service instance."""

    interface: str
    service_instance: NotRequired[int]


class PacketStatistics(TypedDict):
    """Continuity check packet counters."""

    received: NotRequired[int]
    error: NotRequired[int]


class RemoteMep(TypedDict):
    """Remote maintenance endpoint properties and continuity checks."""

    version: NotRequired[str]
    mac_address: NotRequired[str]
    domain_id: NotRequired[str]
    level: NotRequired[int]
    evc: NotRequired[str]
    bridge_domain: NotRequired[int]
    incoming_port: NotRequired[IncomingPort]
    cc_lifetime_seconds: NotRequired[float]
    age_of_last_cc_message_seconds: NotRequired[int]
    cc_packet_statistics: NotRequired[PacketStatistics]
    mep_interface_status: NotRequired[str]
    mep_port_status: NotRequired[str]
    receive_rdi: NotRequired[bool]


class ShowEthernetCfmMaintenancePointsRemoteDetailResult(TypedDict):
    """Remote endpoints by domain, maintenance association, and MPID."""

    domains: dict[DomainName, dict[MaName, dict[Mpid, RemoteMep]]]
    total_remote_meps: NotRequired[int]


def _incoming(value: str) -> IncomingPort:
    match = re.fullmatch(rf"({INTERFACE_NAME})(?: Service Instance (.+))?", value)
    if not match:
        raise ValueError(value)
    port = IncomingPort(interface=interface(match[1]))
    if match[2] and present(match[2]):
        port["service_instance"] = int(match[2])
    return port


def _packets(value: str) -> PacketStatistics | None:
    match = re.fullmatch(r"(.+) \(Received/Error\)", value)
    if not match:
        raise ValueError(value)
    received, error = counts(match[1])
    stats = PacketStatistics()
    if received is not None:
        stats["received"] = received
    if error is not None:
        stats["error"] = error
    return stats or None


_FIELDS: Fields = {
    "Version": ("version", str),
    "MAC Address": ("mac_address", str),
    "Domain Name": ("domain", str),
    "Domain ID": ("domain_id", str),
    "MA Name": ("ma", str),
    "Level": ("level", int),
    "EVC": ("evc", str),
    "Bridge Domain": ("bridge_domain", int),
    "MPID": ("mpid", str),
    "Incoming Port(s)": ("incoming_port", _incoming),
    "CC Lifetime(sec)": ("cc_lifetime_seconds", float),
    "Age of Last CC Message(sec)": ("age_of_last_cc_message_seconds", int),
    "CC Packet Statistics": ("cc_packet_statistics", _packets),
    "MEP interface status": ("mep_interface_status", str),
    "MEP port status": ("mep_port_status", str),
    "Receive RDI": ("receive_rdi", flag),
}


def _endpoint(
    result: ShowEthernetCfmMaintenancePointsRemoteDetailResult, rows: list[str]
) -> None:
    entry: dict[str, object] = {}
    for line in rows:
        read_field(entry, _FIELDS, line)
    if not {"domain", "ma", "mpid"} <= entry.keys():
        raise ValueError(f"Incomplete remote endpoint: {rows}")
    domain = str(entry.pop("domain"))
    ma = str(entry.pop("ma"))
    mpid = str(entry.pop("mpid"))
    points = result["domains"].setdefault(domain, {}).setdefault(ma, {})
    add(points, mpid, cast(RemoteMep, entry), f"MPID: {mpid}")


@register(OS.CISCO_IOSXE, "show ethernet cfm maintenance-points remote detail")
class ShowEthernetCfmMaintenancePointsRemoteDetailParser(
    BaseParser[
        ShowEthernetCfmMaintenancePointsRemoteDetailResult,
        "ShowEthernetCfmMaintenancePointsRemoteDetailResultWithNulls",
    ]
):
    """Parse show ethernet cfm maintenance-points remote detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SWITCHING})

    @classmethod
    def parse(cls, output: str) -> ShowEthernetCfmMaintenancePointsRemoteDetailResult:
        """Read the reported ethernet cfm maintenance-points remote detail data."""
        rows = lines(output, cls.command)
        result = ShowEthernetCfmMaintenancePointsRemoteDetailResult(domains={})
        for index, line in enumerate(rows):
            if line.startswith("Total Remote MEPs:"):
                if index != len(rows) - 1:
                    raise ValueError(
                        f"Unexpected row after MEP total: {rows[index + 1]}"
                    )
                total = rows.pop().partition(":")[2].strip()
                if present(total):
                    if not total.isdecimal():
                        raise ValueError(f"Invalid MEP total: {line}")
                    result["total_remote_meps"] = int(total)
                break
        for header, body in blocks(rows, r"Version:.*"):
            _endpoint(result, [header[0], *body])
        if not result["domains"]:
            raise ValueError("Missing remote maintenance points")
        return result
