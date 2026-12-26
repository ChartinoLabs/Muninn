"""Parse NX-OS 'show grpc gnmi service statistics' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._cli import insert
from ._fields import add_field
from ._tables import NUMBER, blocks, fields, lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_grpc_gnmi_service_statistics import (
        ShowGrpcGnmiServiceStatisticsResultWithNulls,
    )


ServerAddress = Annotated[str, SchemaDoc("gRPC server address and port.")]


class Subscriptions(TypedDict, total=False):
    """Subscriptions by request mode."""

    stream: int
    once: int
    poll: int


class Endpoint(TypedDict, total=False):
    """Endpoint certificates, gRPC limits, calls, and gNMI statistics."""

    cert_not_before: str
    cert_not_after: str
    client_root_cert_not_before: str
    client_root_cert_not_after: str
    max_concurrent_calls: int
    listen_calls: int
    active_calls: int
    keepalive_timeout: int
    created_calls: int
    bad_calls: int
    subscriptions: Subscriptions
    max_gnmi_get_concurrent: int
    max_grpc_message_size: int
    gnmi_synchronous_calls: int
    gnmi_synchronous_errors: int
    gnmi_adapter_errors: int
    gnmi_dtx_errors: int


class ShowGrpcGnmiServiceStatisticsResult(TypedDict):
    """gRPC endpoints by VRF and server address."""

    vrfs: dict[VrfName, dict[ServerAddress, Endpoint]]


_LABELS = {
    "Cert notBefore": "cert_not_before",
    "Cert notAfter": "cert_not_after",
    "Client Root Cert notBefore": "client_root_cert_not_before",
    "Client Root Cert notAfter": "client_root_cert_not_after",
    "Max concurrent calls": "max_concurrent_calls",
    "Listen calls": "listen_calls",
    "Active calls": "active_calls",
    "KeepAlive Timeout": "keepalive_timeout",
    "Number of created calls": "created_calls",
    "Number of bad calls": "bad_calls",
    "Max gNMI::Get concurrent": "max_gnmi_get_concurrent",
    "Max grpc message size": "max_grpc_message_size",
    "gNMI Synchronous calls": "gnmi_synchronous_calls",
    "gNMI Synchronous errors": "gnmi_synchronous_errors",
    "gNMI Adapter errors": "gnmi_adapter_errors",
    "gNMI Dtx errors": "gnmi_dtx_errors",
}
_MODES = (rf"(?P<stream>{NUMBER})/(?P<once>{NUMBER})/(?P<poll>{NUMBER})",)


def _endpoint(rows: list[str]) -> Endpoint:
    endpoint = Endpoint()
    repeated_date = None
    for line in rows:
        # Certificate dates can be echoed immediately after the labeled value.
        if line == repeated_date:
            repeated_date = None
            continue
        label, _, value = line.partition(" : ")
        repeated_date = value if label.startswith("Cert ") else None
        if label == "Subscription stream/once/poll":
            counts = Subscriptions()
            if "subscriptions" in endpoint or not fields(
                value, _MODES, counts, {"stream", "once", "poll"}
            ):
                raise ValueError(f"Invalid subscription counts: {line}")
            endpoint["subscriptions"] = counts
        elif label in _LABELS and value:
            add_field(
                cast(dict[str, object], endpoint), Endpoint, _LABELS[label], value, line
            )
        else:
            raise ValueError(f"Unexpected gRPC statistic: {line}")
    return endpoint


@register(OS.CISCO_NXOS, "show grpc gnmi service statistics")
class ShowGrpcGnmiServiceStatisticsParser(
    BaseParser[
        ShowGrpcGnmiServiceStatisticsResult,
        "ShowGrpcGnmiServiceStatisticsResultWithNulls",
    ]
):
    """Parse show grpc gnmi service statistics on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowGrpcGnmiServiceStatisticsResult:
        """Read the CLI output."""
        result = ShowGrpcGnmiServiceStatisticsResult(vrfs={})
        lines_without_borders = (
            line for line in lines(output) if not re.fullmatch("=+", line)
        )
        for _, rows in blocks(lines_without_borders, "gRPC Endpoint"):
            if len(rows) < 2 or not (vrf := re.fullmatch(r"Vrf : (\S+)", rows[0])):
                raise ValueError(f"Missing endpoint VRF or address: {rows[:2]}")
            if not (server := re.fullmatch(r"Server address : (\S+)", rows[1])):
                raise ValueError(f"Invalid server address: {rows[1]}")
            servers = result["vrfs"].setdefault(vrf[1], {})
            insert(servers, server[1], _endpoint(rows[2:]), rows[1])
        return result
