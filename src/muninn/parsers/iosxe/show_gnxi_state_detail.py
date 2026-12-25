"""Parse IOS-XE gNXI settings and service states."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines, labeled_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_gnxi_state_detail import (
        ShowGnxiStateDetailResultWithNulls,
    )

ServiceName = Annotated[str, SchemaDoc("Server or service heading.")]


class Settings(TypedDict):
    """Server, authentication, and trustpoint settings."""

    server: NotRequired[str]
    server_port: NotRequired[int]
    secure_server: NotRequired[str]
    secure_server_port: NotRequired[int]
    secure_client_authentication: NotRequired[str]
    secure_trustpoint: NotRequired[str]
    secure_client_trustpoint: NotRequired[str]
    secure_password_authentication: NotRequired[str]


class Service(TypedDict):
    """Service state and platform support."""

    admin_state: NotRequired[str]
    oper_status: NotRequired[str]
    supported: NotRequired[str]


class Protocol(TypedDict):
    """Protocol state and individual service sections."""

    admin_state: NotRequired[str]
    oper_status: NotRequired[str]
    state: NotRequired[str]
    services: NotRequired[dict[ServiceName, Service]]


class ShowGnxiStateDetailResult(TypedDict):
    """Server settings and gNMI and gNOI state."""

    settings: NotRequired[Settings]
    gnmi: NotRequired[Protocol]
    gnoi: NotRequired[Protocol]


_SETTINGS = {
    text: text.lower().replace(" ", "_")
    for text in (
        "Server",
        "Server port",
        "Secure server",
        "Secure server port",
        "Secure client authentication",
        "Secure trustpoint",
        "Secure client trustpoint",
        "Secure password authentication",
    )
}
_STATES = {"Admin state": "admin_state", "Oper status": "oper_status"}


def _protocol(lines: list[str]) -> Protocol:
    split = next((i for i, line in enumerate(lines) if ":" not in line), len(lines))
    fields = labeled_fields(lines[:split], {**_STATES, "State": "state"})
    services: dict[str, Service] = {}
    for header, body in blocks(lines[split:], r"(.+ (?:service|Server))"):
        values = labeled_fields(body, {**_STATES, "Supported": "supported"})
        if not values:
            raise ValueError(f"Missing service state: {header[0]}")
        add(services, header[1], cast(Service, values), header[0])
    if services:
        fields["services"] = services
    if not fields:
        raise ValueError("Empty gNXI protocol section")
    return cast(Protocol, fields)


@register(OS.CISCO_IOSXE, "show gnxi state detail")
class ShowGnxiStateDetailParser(
    BaseParser[ShowGnxiStateDetailResult, "ShowGnxiStateDetailResultWithNulls"]
):
    """Parse IOS-XE gNXI settings and service states."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowGnxiStateDetailResult:
        """Keep the service headings under their respective protocols."""
        lines = [line for line in cli_lines(output) if line.strip("-=")]
        fields: dict[str, object] = {}
        for header, body in blocks(lines, r"Settings|GNMI|GNOI"):
            key = header[0].lower()
            if key == "settings":
                settings = labeled_fields(
                    body, _SETTINGS, {"server_port", "secure_server_port"}
                )
                add(fields, key, settings, header[0])
            else:
                add(fields, key, _protocol(body), header[0])
        if not fields:
            raise ValueError("Missing gNXI details")
        return cast(ShowGnxiStateDetailResult, fields)
