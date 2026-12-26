"""Parse IOS-XE telemetry subscription receiver details."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines, labeled_fields
from .show_telemetry_ietf_subscription import SubscriptionId
from .show_telemetry_receiver_name import ReceiverName

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_telemetry_ietf_subscription_receiver import (
        ShowTelemetryIetfSubscriptionReceiverResultWithNulls,
    )

ReceiverAddress = Annotated[str, SchemaDoc("Legacy receiver address.")]
ReceiverPort = Annotated[str, SchemaDoc("Legacy receiver port.")]


class Receiver(TypedDict):
    """Connection state for a named or legacy receiver."""

    protocol: NotRequired[str]
    profile: NotRequired[str]
    connection: NotRequired[str]
    state: str
    explanation: NotRequired[str]


class SubscriptionReceivers(TypedDict):
    """Named receivers and legacy endpoints."""

    named_receivers: NotRequired[dict[ReceiverName, Receiver]]
    legacy_receivers: NotRequired[dict[ReceiverAddress, dict[ReceiverPort, Receiver]]]


class ShowTelemetryIetfSubscriptionReceiverResult(TypedDict):
    """Receivers by subscription ID."""

    subscriptions: dict[SubscriptionId, SubscriptionReceivers]


_LABELS = {
    "Address": "address",
    "Name": "name",
    "Port": "port",
    "Protocol": "protocol",
    "Profile": "profile",
    "Connection": "connection",
    "State": "state",
    "Explanation": "explanation",
}


def _receiver(entry: SubscriptionReceivers, lines: list[str]) -> None:
    fields = labeled_fields(lines, _LABELS, {"port"})
    name = fields.pop("name", None)
    address = fields.pop("address", None)
    port = fields.pop("port", None)
    if "state" not in fields:
        raise ValueError(f"Missing receiver state: {lines}")
    receiver = cast(Receiver, fields)
    if name and not address and port is None:
        add(entry.setdefault("named_receivers", {}), str(name), receiver, lines[0])
    elif address and port is not None and not name:
        ports = entry.setdefault("legacy_receivers", {}).setdefault(str(address), {})
        add(ports, str(port), receiver, lines[0])
    else:
        raise ValueError(f"Invalid receiver identity: {lines}")


@register(OS.CISCO_IOSXE, "show telemetry ietf subscription receiver")
@register(
    OS.CISCO_IOSXE,
    r"show telemetry ietf subscription (?P<id>\d+) receiver",
    doc_template="show telemetry ietf subscription <id> receiver",
)
class ShowTelemetryIetfSubscriptionReceiverParser(
    BaseParser[
        ShowTelemetryIetfSubscriptionReceiverResult,
        "ShowTelemetryIetfSubscriptionReceiverResultWithNulls",
    ]
):
    """Parse IOS-XE telemetry subscription receiver details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowTelemetryIetfSubscriptionReceiverResult:
        """Preserve multiple receivers belonging to one subscription."""
        lines = cli_lines(output)
        if not lines or lines.pop(0) != "Telemetry subscription receivers detail:":
            raise ValueError("Missing subscription receiver heading")
        result = ShowTelemetryIetfSubscriptionReceiverResult(subscriptions={})
        for header, body in blocks(lines, r"Subscription ID:\s+(\d+)"):
            entry = result["subscriptions"].setdefault(header[1], {})
            _receiver(entry, body)
        if not result["subscriptions"]:
            raise ValueError("Missing receivers")
        return result
