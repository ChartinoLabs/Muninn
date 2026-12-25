"""Parse IOS-XE 'show ptp port <interface>' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._timing import Fields, add, blocks, interface, lines, read_field

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ptp_port import ShowPtpPortResultWithNulls


class PortIdentity(TypedDict):
    """Clock and port identifiers in the PTP port identity."""

    clock_identity: NotRequired[str]
    port_number: NotRequired[int]


class Port(TypedDict):
    """Port dataset, including optional protocol intervals and state."""

    port_identity: NotRequired[PortIdentity]
    ptp_version: NotRequired[int]
    ptp_port_number: NotRequired[int]
    ptp_slot_number: NotRequired[int]
    state: NotRequired[str]
    delay_request_interval_log_mean: NotRequired[int]
    announce_receipt_timeout: NotRequired[int]
    announce_interval_log_mean: NotRequired[int]
    sync_interval_log_mean: NotRequired[int]
    delay_mechanism: NotRequired[str]
    peer_delay_request_interval_log_mean: NotRequired[int]
    sync_fault_limit: NotRequired[int]
    ptp_role_primary: NotRequired[str]
    ptp_destination_mac: NotRequired[str]
    local_port_priority: NotRequired[int]


class ShowPtpPortResult(TypedDict):
    """PTP port datasets by interface."""

    interfaces: dict[InterfaceName, Port]


_IDENTITY: Fields = {
    "clock identity": ("clock_identity", str),
    "port number": ("port_number", int),
}
_FIELDS: Fields = {
    "PTP version": ("ptp_version", int),
    "PTP port number": ("ptp_port_number", int),
    "PTP slot number": ("ptp_slot_number", int),
    "Port state": ("state", str),
    "Delay request interval(log mean)": ("delay_request_interval_log_mean", int),
    "Announce receipt time out": ("announce_receipt_timeout", int),
    "Announce interval(log mean)": ("announce_interval_log_mean", int),
    "Sync interval(log mean)": ("sync_interval_log_mean", int),
    "Delay Mechanism": ("delay_mechanism", str),
    "Peer delay request interval(log mean)": (
        "peer_delay_request_interval_log_mean",
        int,
    ),
    "Sync fault limit": ("sync_fault_limit", int),
    "ptp role primary": ("ptp_role_primary", str),
    "ptp destination mac": ("ptp_destination_mac", str),
    "Local port priority": ("local_port_priority", int),
}


def _port(body: list[str]) -> Port:
    entry: dict[str, object] = {}
    identity: dict[str, object] = {}
    for line in body:
        if line.startswith("Port identity:"):
            read_field(identity, _IDENTITY, line.removeprefix("Port identity:"))
        else:
            read_field(entry, _FIELDS, line)
    if identity:
        entry["port_identity"] = identity
    if not entry:
        raise ValueError("Missing PTP port data")
    return cast(Port, entry)


@register(
    OS.CISCO_IOSXE,
    rf"show ptp port (?P<interface>(?!.*\|){INTERFACE_ARGUMENT})",
    doc_template="show ptp port <interface>",
)
class ShowPtpPortParser(BaseParser[ShowPtpPortResult, "ShowPtpPortResultWithNulls"]):
    """Parse show ptp port <interface>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPtpPortResult:
        """Read the reported ptp port <interface> data."""
        ports: dict[str, Port] = {}
        for header, body in blocks(
            lines(output, rf"show ptp port {INTERFACE_ARGUMENT}"),
            rf"PTP PORT DATASET:\s*({INTERFACE_NAME})",
        ):
            add(ports, interface(header[1]), _port(body), header[0])
        if not ports:
            raise ValueError("Missing PTP port datasets")
        return {"interfaces": ports}
