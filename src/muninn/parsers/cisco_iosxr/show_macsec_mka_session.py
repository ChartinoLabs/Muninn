"""Parser for 'show macsec mka session' on IOS-XR."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._macsec import add_role, session_rows
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_macsec_mka_session import (
        ShowMacsecMkaSessionResultWithNulls,
    )


class SessionFields(TypedDict):
    """Columns for one MKA participant."""

    local_tx_sci: str
    peers: int
    status: str
    key_server: bool
    psk_eap: NotRequired[str]
    ckn: NotRequired[str]


class SessionEntry(SessionFields):
    """An interface with an optional concurrent fallback participant."""

    fallback: NotRequired[SessionFields]


ShowMacsecMkaSessionResult = dict[InterfaceName, SessionEntry]

_ROW = re.compile(
    r"(?P<interface>\S+)\s+(?P<local_tx_sci>\S+/[\da-f]+)\s+"
    r"(?P<peers>\d+)\s+(?P<status>\S+)\s+(?P<key_server>YES|NO)"
    r"(?:\s+(?P<psk_eap>\S+)(?:\s+(?P<ckn>\S+))?)?",
    re.I,
)


@register(OS.CISCO_IOSXR, "show macsec mka session")
class ShowMacsecMkaSessionParser(
    BaseParser[ShowMacsecMkaSessionResult, "ShowMacsecMkaSessionResultWithNulls"]
):
    """Parse MKA peers and key-server roles by canonical interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MACSEC, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacsecMkaSessionResult:
        """Keep a lone session at the original path, including fallback-only ports."""
        ports: dict[str, dict[str, SessionEntry]] = {}
        for _, port, row in session_rows(output, _ROW):
            entry = SessionEntry(
                local_tx_sci=row["local_tx_sci"],
                peers=int(row["peers"]),
                status=row["status"],
                key_server=row["key_server"].upper() == "YES",
            )
            if row["psk_eap"]:
                entry["psk_eap"] = row["psk_eap"]
            if row["ckn"]:
                entry["ckn"] = row["ckn"]
            add_role(ports.setdefault(port, {}), row["psk_eap"], entry)

        result: ShowMacsecMkaSessionResult = {}
        for port, roles in ports.items():
            main = roles.get("principal") or roles["fallback"]
            if len(roles) == 2:
                main["fallback"] = roles["fallback"]
            result[port] = main
        if not result:
            raise ValueError("No MACsec MKA session rows")
        return result
