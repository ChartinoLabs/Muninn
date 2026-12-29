"""Parse Aruba AOS-CX port access client status."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.aruba_aoscx._aoscx_fields import (
    blocks,
    field_rows,
    fields,
    insert,
    interface,
    lines,
    quantity,
)
from muninn.patterns import MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_aoscx.show_aaa_authentication_port_access_interface_all_client_status import (  # noqa: E501
        ShowAaaAuthenticationPortAccessInterfaceAllClientStatusResultWithNulls,
    )


ClientMac = Annotated[str, SchemaDoc("Port access client MAC address.")]


class Session(TypedDict, total=False):
    """Session duration and addresses."""

    session_time_seconds: int
    ipv4_address: str
    ipv6_address: str


class Authentication(TypedDict, total=False):
    """Authentication status and ordered method results."""

    status: str
    auth_precedence: list[str]


class Authorization(TypedDict, total=False):
    """Authorization status and assigned role."""

    role: str
    status: str


class Client(TypedDict, total=False):
    """Client information for a port access session."""

    name: str
    session: Session
    authentication: Authentication
    authorization: Authorization


class ShowAaaAuthenticationPortAccessInterfaceAllClientStatusResult(TypedDict):
    """Port access clients by port and client MAC address."""

    interfaces: dict[InterfaceName, dict[ClientMac, Client]]


_CLIENT = re.compile(rf"Client ({MAC_ADDRESS_COLON}),\s*(.*)")
_SECTION = re.compile(r"(Session|Authentication|Authorization) Details")
_SESSION = {
    "Port": "port",
    "Session Time": "time",
    "IPv4 Address": "ipv4_address",
    "IPv6 Address": "ipv6_address",
}


def _session(rows: list[str]) -> tuple[str, Session]:
    port = None
    session = Session()
    for key, value, row in field_rows(rows, _SESSION):
        if key == "port":
            port = interface(value)
        elif key == "time":
            duration = quantity(value, "s", row)
            if duration is not None:
                session["session_time_seconds"] = duration
        elif key == "ipv4_address":
            session["ipv4_address"] = value
        else:
            session["ipv6_address"] = value
    if port is None:
        raise ValueError(f"Missing session port: {rows}")
    return port, session


def _authentication(rows: list[str]) -> Authentication:
    values = fields(rows, {"Status": "status", "Auth Precedence": "precedence"})
    auth = Authentication()
    if "status" in values:
        auth["status"] = values["status"]
    if "precedence" in values:
        auth["auth_precedence"] = values["precedence"].split(", ")
    return auth


def _client(name: str, rows: list[str]) -> tuple[str, Client]:
    groups: dict[str, list[str]] = {}
    for match, group in blocks(rows, _SECTION):
        insert(groups, match[1], group, match[0])
    if "Session" not in groups:
        raise ValueError(f"Missing session details for {name}")
    port, session = _session(groups["Session"])
    client = Client()
    if populated(name):
        client["name"] = name
    if session:
        client["session"] = session
    if "Authentication" in groups and (
        auth := _authentication(groups["Authentication"])
    ):
        client["authentication"] = auth
    if "Authorization" in groups:
        values = fields(groups["Authorization"], {"Role": "role", "Status": "status"})
        if values:
            client["authorization"] = cast(Authorization, values)
    return port, client


@register(
    OS.ARUBA_AOSCX, "show aaa authentication port-access interface all client-status"
)
class ShowAaaAuthenticationPortAccessInterfaceAllClientStatusParser(
    BaseParser[
        ShowAaaAuthenticationPortAccessInterfaceAllClientStatusResult,
        "ShowAaaAuthenticationPortAccessInterfaceAllClientStatusResultWithNulls",
    ]
):
    """Parse 'show aaa authentication port-access interface all client-status'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.AAA, ParserTag.SECURITY}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowAaaAuthenticationPortAccessInterfaceAllClientStatusResult:
        """Read client sessions, authentication, and authorization."""
        rows = lines(output, cls.command)
        if rows[0] != "Port Access Client Status Details":
            raise ValueError(f"Expected client status details: {rows[0]}")
        result = ShowAaaAuthenticationPortAccessInterfaceAllClientStatusResult(
            interfaces={}
        )
        for match, group in blocks(rows[1:], _CLIENT):
            port, client = _client(match[2], group)
            insert(
                result["interfaces"].setdefault(port, {}), match[1], client, match[0]
            )
        return result
