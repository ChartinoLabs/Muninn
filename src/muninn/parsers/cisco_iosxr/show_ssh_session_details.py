"""Parse IOS-XR show ssh session details."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ssh_session_details import SessionsWithNulls

SessionId = Annotated[str, SchemaDoc("SSH session ID.")]


class Algorithms(TypedDict):
    """Algorithms negotiated on an SSH session."""

    key_exchange: str
    public_key: str
    in_cipher: str
    out_cipher: str
    in_mac: str
    out_mac: str


class Sessions(TypedDict):
    """SSH sessions by direction and ID."""

    version: NotRequired[str]
    incoming: NotRequired[dict[SessionId, Algorithms]]
    outgoing: NotRequired[dict[SessionId, Algorithms]]


@register(OS.CISCO_IOSXR, "show ssh session details")
class ShowSshSessionDetailsParser(BaseParser[Sessions, "SessionsWithNulls"]):
    """Parse show ssh session details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> Sessions:
        """Read IOS-XR ssh session details output."""
        result = Sessions()
        sessions = None
        header = False
        for raw in output.splitlines():
            line = raw.strip()
            if m := re.fullmatch(r"SSH version\s*:\s*(\S+)", line):
                result["version"] = m[1]
            elif line.split()[:2] == ["id", "key-exchange"]:
                header = True
            elif line == "Incoming Session":
                sessions = result.setdefault("incoming", {})
            elif line == "Outgoing connection":
                sessions = result.setdefault("outgoing", {})
            elif line.lower().endswith((" session", " connection")):
                sessions = None
            elif header and sessions is not None and re.match(r"\d+(?:\s|$)", line):
                sid, kex, key, inc, outc, inmac, outmac = line.split()
                if sid in sessions:
                    raise ValueError(f"Misplaced or duplicate session: {line}")
                sessions[sid] = Algorithms(
                    key_exchange=kex,
                    public_key=key,
                    in_cipher=inc,
                    out_cipher=outc,
                    in_mac=inmac,
                    out_mac=outmac,
                )
        if not header and sessions is None and "version" not in result:
            raise ValueError("No SSH session data")
        # Preserve the empty table result for a bare column header.
        return result or Sessions(incoming={}, outgoing={})
