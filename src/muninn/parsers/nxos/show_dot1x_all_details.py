"""Parse NX-OS 'show dot1x all details' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines, placeholder
from muninn.parsers.nxos._fields import add_field, field_value, interface_name
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_dot1x_all_details import (
        ShowDot1xAllDetailsResultWithNulls,
    )


Supplicant = Annotated[str, SchemaDoc("Supplicant MAC address.")]


class Dot1xClient(TypedDict, total=False):
    """A supplicant's authentication state."""

    eap_method: int
    session_id: str
    auth_sm_state: str
    auth_bend_sm_state: str
    port_status: str
    authentication_method: str
    authenticated_by: str
    reauth_period: int
    reauth_action: str
    time_to_next_reauth: int | str


class Dot1xPort(TypedDict, total=False):
    """Per-port configuration and authenticator client list."""

    sysauthcontrol: str
    protocol_version: int
    pae: str
    port_control: str
    host_mode: str
    reauthentication: str
    quiet_period: int
    server_timeout: int
    supp_timeout: int
    reauth_period: int
    reauth_period_source: str
    reauth_max: int
    max_req: int
    tx_period: int
    rate_limit_period: int
    mac_auth_bypass: str
    port_status: str
    clients: dict[Supplicant, Dot1xClient]


class ShowDot1xAllDetailsResult(TypedDict):
    """802.1X details by interface."""

    interfaces: dict[InterfaceName, Dot1xPort]


def _port_field(port: dict[str, object], line: str) -> None:
    label, value = field_value(line, "=")
    if label == "ReAuthPeriod" and (match := re.fullmatch(r"(\S+) \((.+)\)", value)):
        value = match[1]
        add_field(port, Dot1xPort, "reauth_period_source", match[2], line)
    field = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", label.replace("ReAuth", "Reauth"))
    add_field(
        port, Dot1xPort, field.lower().replace("-", "_").replace(" ", "_"), value, line
    )


def _clients(rows: list[str]) -> dict[str, Dot1xClient]:
    clients: dict[str, Dot1xClient] = {}
    current: dict[str, object] = {}
    pending = False
    for line in rows:
        label, value = field_value(line, "=")
        if label == "EAP Method":
            if pending:
                raise ValueError(f"Duplicate method: {line}")
            current = {}
            pending = True
            add_field(
                current,
                Dot1xClient,
                "eap_method",
                value.removeprefix("(").removesuffix(")"),
                line,
            )
        elif label == "Supplicant" and not placeholder(value):
            if not pending:
                current = {}
            insert(clients, value, cast(Dot1xClient, current), line)
            pending = False
        elif clients and not pending:
            field = {
                "ReAuthPeriod": "reauth_period",
                "ReAuthAction": "reauth_action",
                "TimeToNextReauth": "time_to_next_reauth",
            }.get(label, label.lower().replace(" ", "_"))
            add_field(current, Dot1xClient, field, value, line)
        else:
            raise ValueError(f"Expected supplicant: {line}")
    if pending or not clients:
        raise ValueError(f"Missing supplicant after {rows[-1:]}")
    return clients


def _port(block: list[str]) -> tuple[str, Dot1xPort]:
    data: dict[str, object] = {}
    name = ""
    for index, line in enumerate(block):
        if line.startswith("Sysauthcontrol "):
            add_field(
                data, Dot1xPort, "sysauthcontrol", line.split(maxsplit=1)[1], line
            )
        elif line.startswith("Dot1x Protocol Version "):
            add_field(
                data,
                Dot1xPort,
                "protocol_version",
                line.removeprefix("Dot1x Protocol Version "),
                line,
            )
        elif line.startswith("Dot1x Info for "):
            name = interface_name(line.removeprefix("Dot1x Info for "), line)
        elif line == "Dot1x Authenticator Client List Empty":
            insert(data, "clients", {}, line)
        elif line == "Dot1x Authenticator Client List":
            insert(data, "clients", _clients(block[index + 1 :]), line)
            break
        else:
            _port_field(data, line)
    if not name or not data:
        raise ValueError(f"Incomplete dot1x block: {block}")
    return name, cast(Dot1xPort, data)


@register(OS.CISCO_NXOS, "show dot1x all details")
class ShowDot1xAllDetailsParser(
    BaseParser[ShowDot1xAllDetailsResult, "ShowDot1xAllDetailsResultWithNulls"]
):
    """Parse 'show dot1x all details'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.AAA, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowDot1xAllDetailsResult:
        """Read the CLI output."""
        interfaces: dict[str, Dot1xPort] = {}
        block: list[str] = []
        has_port = False
        for line in lines(output, "show dot1x all details"):
            if has_port and line.startswith(
                ("Sysauthcontrol ", "Dot1x Protocol Version ", "Dot1x Info for ")
            ):
                name, port = _port(block)
                insert(interfaces, name, port, name)
                block = []
                has_port = False
            block.append(line)
            if line.startswith("Dot1x Info for "):
                has_port = True
        name, port = _port(block)
        insert(interfaces, name, port, name)
        return {"interfaces": interfaces}
