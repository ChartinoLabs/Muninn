"""Parse OneAccess OneOS 'show tacacs-server' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    cells,
    insert,
    lines,
    port,
    present,
    require,
    table,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_tacacs_server import (
        ShowTacacsServerResultWithNulls,
    )

ServerAddress = Annotated[str, SchemaDoc("TACACS+ server address.")]


class Server(TypedDict):
    """Configured TACACS+ server."""

    port: NotRequired[int]
    secret_key: NotRequired[str]
    interface: NotRequired[str]


class ShowTacacsServerResult(TypedDict):
    """TACACS+ servers and source interfaces per VRF."""

    servers: NotRequired[dict[ServerAddress, Server]]
    vrfs: NotRequired[dict[VrfName, dict[ServerAddress, Server]]]


@register(OS.ONEACCESS_ONEOS, "show tacacs-server")
class ShowTacacsServerParser(
    BaseParser[ShowTacacsServerResult, "ShowTacacsServerResultWithNulls"]
):
    """Parse 'show tacacs-server'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA})

    @classmethod
    def parse(cls, output: str) -> ShowTacacsServerResult:
        """Read TACACS+ servers and source interfaces per VRF."""
        rows = lines(output, cls.command)
        if rows[0].startswith("-----"):
            require(r"-+ List of TACACS\+ server -+", rows.pop(0))
            data = table(rows, "IP address Port Secret Key Source address VRF")
        else:
            data = table(rows, "IP address Port number Secret Key Interface VRF")
            require("-+", data.pop(0))
        result: dict = {}
        for row in data:
            m = require(
                rf"({IPV4_ADDRESS})\s+(\S+)(?:\s+(?!\S+ \d[\d/.]*\b)(\S+))?"
                r"(?:\s+(\S+ \d[\d/.]*|-+|N/A))?(?:\s+(\S+))?",
                row,
            )
            secret, interface, vrf = m.groups()[2:]
            if m.start(3) >= rows[0].index("VRF"):
                # Only the VRF is printed after the port.
                secret, vrf = None, secret
            entry = cells(
                row,
                ("port", "secret_key", "interface"),
                (m[2], secret, interface),
                {"port": int, "interface": port},
            )
            if present(vrf):
                servers = result.setdefault("vrfs", {}).setdefault(vrf, {})
            else:
                servers = result.setdefault("servers", {})
            insert(servers, m[1], entry, row)
        if not result:
            raise ValueError("Missing TACACS+ server rows")
        return cast(ShowTacacsServerResult, result)
