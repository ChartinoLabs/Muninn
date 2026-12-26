"""Parse IOS-XE `show crypto sockets` output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import report_lines
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import NUMBER, Lines, has_value
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_sockets import ShowCryptoSocketsResultWithNulls


LocalIdentity = Annotated[
    str, SchemaDoc("Local selector in address/mask/protocol/port order.")
]
MapName = Annotated[str, SchemaDoc("Crypto map name of the listening socket.")]


class Identity(TypedDict):
    """Local or remote identity in port-before-protocol order."""

    address: str
    mask: str
    port: NotRequired[int]
    protocol: NotRequired[int]


class Socket(TypedDict):
    """Socket peers, traffic selectors, and client state."""

    local_peer: str
    remote_peer: NotRequired[str]
    local_ident: NotRequired[Identity]
    remote_ident: NotRequired[Identity]
    true_idents: NotRequired[dict[LocalIdentity, list[str]]]
    ipsec_profile: NotRequired[str]
    socket_state: NotRequired[str]
    client: NotRequired[str]
    client_state: NotRequired[str]


class Listener(TypedDict):
    """Listening client and IPsec profile."""

    client: NotRequired[str]
    profile: NotRequired[str]


class ShowCryptoSocketsResult(TypedDict):
    """Crypto connections by interface and listeners by map name."""

    connections: NotRequired[int]
    interfaces: dict[InterfaceName, Socket]
    listeners: NotRequired[dict[MapName, Listener]]


_IDENT = rf"\s+Ident\s+\(addr/mask/port/prot\):\s+\(([^/]+)/([^/]+)/{NUMBER}/{NUMBER}\)"
_SELECTOR = r"[^\s/]+/[^\s/]+/\d+/\d+"


def _identity(match: re.Match[str]) -> Identity:
    identity = Identity(address=match[1], mask=match[2])
    if match[3]:
        identity["port"] = int(match[3])
    if match[4]:
        identity["protocol"] = int(match[4])
    return identity


def _selectors(lines: Lines) -> dict[str, list[str]]:
    selectors: dict[str, list[str]] = {}
    while pair := lines.take(rf"({_SELECTOR})\s+->\s+({_SELECTOR})"):
        remotes = selectors.setdefault(pair[1], [])
        if pair[2] in remotes:
            raise ValueError(f"Duplicate selector pair: {pair[0]}")
        remotes.append(pair[2])
    return selectors


def _socket(lines: Lines, header: re.Match[str]) -> Socket:
    socket = Socket(local_peer=header[2])
    if has_value(header[3]):
        socket["remote_peer"] = header[3]
    if local := lines.take("Local" + _IDENT):
        socket["local_ident"] = _identity(local)
    if remote := lines.take("Remote" + _IDENT):
        socket["remote_ident"] = _identity(remote)
    if lines.take(r"TRUE\s+[Ii]dent \(addr/mask/prot/port\): \{LOCAL -> REMOTE\}"):
        socket["true_idents"] = _selectors(lines)
    if profile := lines.value(r'IPSec Profile:\s+"([^"]+)"'):
        socket["ipsec_profile"] = profile
    if state := lines.value(r"Socket State:\s+(.+)"):
        socket["socket_state"] = state
    if client := lines.take(r'Client:\s+"([^"]+)"\s+\(Client State:\s+(.+)\)'):
        if has_value(client[1]):
            socket["client"] = client[1]
        if has_value(client[2]):
            socket["client_state"] = client[2]
    return socket


@register(OS.CISCO_IOSXE, "show crypto sockets")
class ShowCryptoSocketsParser(
    BaseParser[ShowCryptoSocketsResult, "ShowCryptoSocketsResultWithNulls"]
):
    """Read show crypto sockets output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoSocketsResult:
        """Parse the CLI output."""
        output = re.sub(
            r"(?m)^([ \t]*\S+)\s*\r?\n[ \t]+(?=Peers \(local/remote\):)", r"\1 ", output
        )
        lines = report_lines(output, cls.command)
        total = lines.expect(rf"Number of Crypto Socket connections\s+{NUMBER}")
        result = ShowCryptoSocketsResult(interfaces={})
        if total[1]:
            result["connections"] = int(total[1])
        while header := lines.take(
            r"(\S+)\s+Peers \(local/remote\):\s+([^/\s]+)/(\S*)"
        ):
            name = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
            add(result["interfaces"], name, _socket(lines, header), header[0])
        if lines.take("Crypto Sockets in Listen state:"):
            listeners: dict[str, Listener] = {}
            while lines.rows:
                row = lines.expect(
                    r'Client: "([^"]+)" Profile: "([^"]+)" Map-name: "([^"]+)"'
                )
                listener = Listener()
                if has_value(row[1]):
                    listener["client"] = row[1]
                if has_value(row[2]):
                    listener["profile"] = row[2]
                add(listeners, row[3], listener, row[0])
            result["listeners"] = listeners
        lines.finish()
        if result.get("connections") and not result["interfaces"]:
            raise ValueError("Missing crypto socket connections")
        return result
