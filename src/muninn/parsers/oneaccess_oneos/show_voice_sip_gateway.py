"""Parse OneAccess OneOS 'show voice sip-gateway' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    COUNT,
    PAIR,
    cells,
    insert,
    lines,
    present,
    read_fields,
    table,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_voice_sip_gateway import (
        ShowVoiceSipGatewayResultWithNulls,
    )

Transport = Annotated[str, SchemaDoc("Socket transport protocol.")]
SocketIndex = Annotated[str, SchemaDoc("Socket index.")]
Server = Annotated[str, SchemaDoc("Registrar server and port.")]
Reason = Annotated[str, SchemaDoc("Packet drop reason.")]


class Registrar(TypedDict):
    """Endpoint registration totals."""

    registered_endpoints: NotRequired[int]
    max_to_register: NotRequired[int]


class ShowVoiceSipGatewayResult(TypedDict):
    """SIP gateway registration, sockets, and call statistics."""

    gateway_state: NotRequired[str]
    oper_status: NotRequired[str]
    sockets: NotRequired[dict[Transport, dict[SocketIndex, str]]]
    registration_state: NotRequired[str]
    rtp_monitoring: NotRequired[str]
    registrars: NotRequired[dict[Server, Registrar]]
    bandwidth_used_bps: NotRequired[int]
    cac_bps: NotRequired[int]
    bandwidth_unused_bps: NotRequired[int]
    bandwidth_threshold: NotRequired[str]
    max_bandwidth_exceeded: NotRequired[int]
    lower_switching: NotRequired[int]
    registration_errors: NotRequired[int]
    sip_protocol_mode: NotRequired[str]
    configured_sip_protocol_mode: NotRequired[str]
    current_calls: NotRequired[int]
    released_by_rtp_monitoring: NotRequired[int]
    authentication_rejects: NotRequired[int]
    dropped_packets: NotRequired[int]
    drop_reasons: NotRequired[dict[Reason, int]]


_GATEWAY = {
    r"Gateway state\s+(.+)": ("gateway_state",),
    r"Operstatus\s+(.+)": ("oper_status",),
    r"Registration state\s+(.+)": ("registration_state",),
    r"RTP monitoring\s+(.+)": ("rtp_monitoring",),
    r"Bandwidth really used/CAC value/unused\s+(\S+) / (\S+)/ (\S+) bps": (
        "bandwidth_used_bps",
        "cac_bps",
        "bandwidth_unused_bps",
    ),
    r"Threshold of bandwidth to switch\s+(.+)": ("bandwidth_threshold",),
    r"Max Bandwidth exceeded\s+(\S+)": ("max_bandwidth_exceeded",),
    r"Number of lower switching\s+(\S+)": ("lower_switching",),
    r"Registration errors\s+(\S+)": ("registration_errors",),
    r"Current sip-protocol-mode\s+(\S+)\s+\(config : (.+)\)": (
        "sip_protocol_mode",
        "configured_sip_protocol_mode",
    ),
    r"Current call\s+(\S+)": ("current_calls",),
    r"Calls released by rtp monitoring\s+(\S+)": ("released_by_rtp_monitoring",),
    r"Authentication Rejects\s+(\S+)": ("authentication_rejects",),
    r"Dropped packets\s+(\S+)": ("dropped_packets",),
}
_NUMBERS = dict.fromkeys(
    (
        "bandwidth_used_bps",
        "cac_bps",
        "bandwidth_unused_bps",
        "max_bandwidth_exceeded",
        "lower_switching",
        "registration_errors",
        "current_calls",
        "released_by_rtp_monitoring",
        "authentication_rejects",
        "dropped_packets",
    ),
    int,
)


@register(OS.ONEACCESS_ONEOS, "show voice sip-gateway")
class ShowVoiceSipGatewayParser(
    BaseParser[ShowVoiceSipGatewayResult, "ShowVoiceSipGatewayResultWithNulls"]
):
    """Parse 'show voice sip-gateway'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> ShowVoiceSipGatewayResult:
        """Read SIP gateway registration, sockets, and call statistics."""
        rows = table(lines(output, cls.command), "Sip-Gateway statistics :")
        result: dict = {}
        sockets: dict | None = None
        for row in rows:
            if row in (
                "SIP-GW entity opened sockets:",
                "Nb Registered endpoints/Max to register/Registrar server:",
            ):
                continue
            if m := re.fullmatch(r"(\S+) sockets:", row):
                sockets = {}
                insert(result.setdefault("sockets", {}), m[1], sockets, row)
            elif sockets is not None and (
                m := re.fullmatch(r"Sockidx: (\d+), (\S+)", row)
            ):
                insert(sockets, m[1], m[2], row)
            elif m := re.fullmatch(rf"\[{PAIR}\]\s+(\S+)", row):
                keys = ("registered_endpoints", "max_to_register")
                entry = cells(row, keys, m.groups()[:2], dict.fromkeys(keys, int))
                insert(result.setdefault("registrars", {}), m[3], entry, row)
            elif m := re.fullmatch(rf"due to (.+?)\s+({COUNT})", row):
                if present(m[2]):
                    insert(result.setdefault("drop_reasons", {}), m[1], int(m[2]), row)
            else:
                read_fields(result, row, _GATEWAY, _NUMBERS)
        return cast(ShowVoiceSipGatewayResult, result)
