"""Parse IOS-XE 'show ip nhrp nhs' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER, UNSET, command_body
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_nhrp_nhs import (
        ShowIpNhrpNhsResultWithNulls,
    )


ServerAddress = Annotated[str, SchemaDoc("Next hop server IPv4 address.")]
RequestId = Annotated[str, SchemaDoc("Pending registration request ID.")]


class Server(TypedDict):
    """Next hop server and optional registration details."""

    flags: NotRequired[str]
    nbma_address: NotRequired[str]
    priority: NotRequired[int]
    cluster: NotRequired[int]
    requests_sent: NotRequired[int]
    requests_failed: NotRequired[int]
    replies_received: NotRequired[int]
    last_reply_ago: NotRequired[str]
    current_request_id: NotRequired[int]
    ack: NotRequired[int]
    protection_socket_requested: NotRequired[bool]


class Registration(TypedDict):
    """One pending registration request."""

    ret: NotRequired[int]
    nhs: str
    status: NotRequired[str]
    interface: NotRequired[str]


class ShowIpNhrpNhsResult(TypedDict):
    """Servers by tunnel and address, followed by any pending requests."""

    interfaces: dict[InterfaceName, dict[ServerAddress, Server]]
    pending_registration_requests: NotRequired[dict[RequestId, Registration]]


_ECHO = r"show ip nhrp nhs(?: tunnel ?\d+)?(?: detail)?"
_INTERFACE = re.compile(rf"({INTERFACE_NAME}):")
_SERVER = re.compile(
    rf"(?P<address>{IPV4_ADDRESS})(?: (?P<flags>not set|\S+))?"
    rf"(?: NBMA Address: (?P<nbma_address>{IPV4_ADDRESS}|{PLACEHOLDER}))?"
    rf" priority = (?P<priority>{NUMBER}) cluster =(?: (?P<cluster>{NUMBER}))?"
    rf"(?: req-sent (?P<requests_sent>{NUMBER})"
    rf" req-failed (?P<requests_failed>{NUMBER})"
    rf" repl-recv(?: (?P<replies_received>{NUMBER}))?"
    r"(?: \((?P<last_reply_ago>not set|\S+) ago\))?)?",
    re.I,
)
_REQUEST = re.compile(rf"Current Request ID: ({NUMBER})(?: \(Ack: ({NUMBER})\))?")
_SOCKET = re.compile(r"Protection Socket Requested: (not set|\S+)", re.I)
_PENDING = re.compile(
    rf"Registration Request: Reqid (\d+), Ret ({NUMBER}) NHS ({IPV4_ADDRESS}) "
    rf"(not set|\S+)(?: \(({INTERFACE_NAME})\))?"
)


def _server(match: re.Match[str]) -> Server:
    fields: dict[str, str | int] = {}
    for key, value in match.groupdict().items():
        if key != "address" and value and value.casefold() not in UNSET:
            fields[key] = (
                value
                if key in {"flags", "nbma_address", "last_reply_ago"}
                else int(value)
            )
    return cast(Server, fields)


def _detail(entry: Server, line: str, seen: set[str]) -> None:
    label = line.partition(":")[0]
    if label in seen:
        raise ValueError(f"Duplicate NHS detail: {line}")
    seen.add(label)
    if match := _REQUEST.fullmatch(line):
        if match[1].isdecimal():
            entry["current_request_id"] = int(match[1])
        if match[2] and match[2].isdecimal():
            entry["ack"] = int(match[2])
    elif match := _SOCKET.fullmatch(line):
        value = match[1].casefold()
        if value not in UNSET:
            if value not in {"true", "false"}:
                raise ValueError(f"Invalid NHS socket: {line}")
            entry["protection_socket_requested"] = value == "true"
    else:
        raise ValueError(f"Unexpected NHS detail: {line}")


def _servers(lines: list[str]) -> dict[str, dict[str, Server]]:
    interfaces: dict[str, dict[str, Server]] = {}
    servers = entry = None
    seen: set[str] = set()
    for line in lines:
        if match := _INTERFACE.fullmatch(line):
            interface = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
            if interface in interfaces:
                raise ValueError(f"Duplicate NHS interface: {line}")
            servers = interfaces[interface] = {}
            entry = None
        elif servers is not None and (match := _SERVER.fullmatch(line)):
            if match["address"] in servers:
                raise ValueError(f"Duplicate NHS: {line}")
            seen.clear()
            entry = servers[match["address"]] = _server(match)
        elif entry is not None:
            _detail(entry, line, seen)
        else:
            raise ValueError(f"Unexpected NHS row: {line}")
    if not interfaces or not all(interfaces.values()):
        raise ValueError("Missing NHS entries")
    return interfaces


def _pending(lines: list[str]) -> dict[str, Registration]:
    requests: dict[str, Registration] = {}
    for line in lines:
        match = _PENDING.fullmatch(line)
        if not match or match[1] in requests:
            raise ValueError(f"Malformed or duplicate registration: {line}")
        request = Registration(nhs=match[3])
        if match[2].isdecimal():
            request["ret"] = int(match[2])
        if match[4].casefold() not in UNSET:
            request["status"] = match[4]
        if match[5]:
            request["interface"] = canonical_interface_name(match[5], os=OS.CISCO_IOSXE)
        requests[match[1]] = request
    return requests


@register(
    OS.CISCO_IOSXE,
    r"show ip nhrp nhs (?P<tunnel>tunnel ?\d+) detail",
    doc_template="show ip nhrp nhs <tunnel> detail",
)
@register(OS.CISCO_IOSXE, "show ip nhrp nhs detail")
@register(
    OS.CISCO_IOSXE,
    r"show ip nhrp nhs (?P<tunnel>tunnel ?\d+)",
    doc_template="show ip nhrp nhs <tunnel>",
)
@register(OS.CISCO_IOSXE, "show ip nhrp nhs")
class ShowIpNhrpNhsParser(
    BaseParser[ShowIpNhrpNhsResult, "ShowIpNhrpNhsResultWithNulls"]
):
    """Parse NHRP next hop servers with or without detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpNhrpNhsResult:
        """Read the server table separately from the pending request list."""
        output = command_body(output, _ECHO)
        lines = [" ".join(line.split()) for line in output.splitlines() if line.strip()]
        if lines and lines[0].startswith("Legend:"):
            lines.pop(0)
        heading = "Pending Registration Requests:"
        end = lines.index(heading) if heading in lines else len(lines)
        result = ShowIpNhrpNhsResult(interfaces=_servers(lines[:end]))
        if end < len(lines):
            result["pending_registration_requests"] = _pending(lines[end + 1 :])
        return result
