"""Parse show sdwan zonebfwdp sessions on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add
from ._sdwan_tables import cells, missing, number, table

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_zonebfwdp_sessions import (
        ShowSdwanZonebfwdpSessionsResultWithNulls,
    )


SessionId = Annotated[str, SchemaDoc("Firewall session ID.")]


class Session(TypedDict):
    """Traffic and classification for a firewall session."""

    state: str
    source_ip: str
    dest_ip: str
    source_port: NotRequired[int]
    dest_port: NotRequired[int]
    protocol: str
    source_vrf: str
    dest_vrf: str
    source_vpn_id: NotRequired[int]
    dest_vpn_id: NotRequired[int]
    zp_name: str
    classmap_name: str
    nat_flags: NotRequired[str]
    internal_flags: NotRequired[str]
    total_initiator_bytes: NotRequired[int]
    total_responder_bytes: NotRequired[int]
    application_type: NotRequired[str]


class ShowSdwanZonebfwdpSessionsResult(TypedDict):
    """Sessions by session ID."""

    sessions: dict[SessionId, Session]


def _session(line: str, header: str) -> tuple[str, Session]:
    # The compact output has no padding and a single APPLICATION TYPE label.
    fields = line.split()
    if "  " in header and (
        len(fields) < 17
        or (len(fields) == 17 and line.rfind(fields[-1]) >= header.index("TYPE"))
    ):
        fields = cells(line, header)
    if len(fields) == 17:
        fields.append("")
    if (
        len(fields) != 18
        or not fields[0].isdecimal()
        or not IPV4_ADDRESS_RE.fullmatch(fields[2])
        or not IPV4_ADDRESS_RE.fullmatch(fields[3])
    ):
        raise ValueError(f"Invalid firewall session: {line}")
    entry: dict[str, str | int] = {}
    for (key, kind), value in zip(
        Session.__annotations__.items(), fields[1:], strict=True
    ):
        if kind == NotRequired[int]:
            if not missing(value):
                entry[key] = number(value, line)
        elif kind is str:
            if not value:
                raise ValueError(f"Incomplete firewall session: {line}")
            entry[key] = value
        elif not missing(value):
            entry[key] = value
    return fields[0], cast(Session, entry)


@register(OS.CISCO_IOSXE, "show sdwan zonebfwdp sessions")
class ShowSdwanZonebfwdpSessionsParser(
    BaseParser[
        ShowSdwanZonebfwdpSessionsResult, "ShowSdwanZonebfwdpSessionsResultWithNulls"
    ]
):
    """Parse show sdwan zonebfwdp sessions output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SDWAN, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSdwanZonebfwdpSessionsResult:
        """Read the CLI records and reject unexpected rows."""
        header, rows = table(
            output,
            "ID STATE SRC IP DST IP PORT PORT PROTOCOL VRF VRF ID ID ZP NAME "
            "CLASSMAP NAME FLAGS FLAGS BYTES BYTES (?:APPLICATION )?TYPE",
        )
        # The compact capture ends with a standalone triple quote.
        if rows[-1] == "'''":
            rows.pop()
        result = ShowSdwanZonebfwdpSessionsResult(sessions={})
        while rows:
            line = rows.popleft()
            session_id, entry = _session(line, header)
            add(result["sessions"], session_id, entry, line)
        if not result["sessions"]:
            raise ValueError("Missing firewall sessions")
        return result
