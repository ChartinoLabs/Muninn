"""Parse IOS-XE show lisp session <rloc> output."""

import re
from collections.abc import Mapping
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fields import (
    add,
    named_blocks,
    read_fields,
)
from muninn.parsers.iosxe._security import IP_ADDRESS
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

from ._lisp_reports import ENDPOINT, NAME, Endpoint, sections, values
from ._lisp_tables import InstanceId, RouterId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_session_rloc import (
        ShowLispSessionRlocResultWithNulls,
    )


UserType = Annotated[str, SchemaDoc("Session user type.")]


class User(TypedDict, total=False):
    """In/out counters and state for a session user."""

    inbound: int
    outbound: int
    state: str


class Peer(TypedDict, total=False):
    """Session state, traffic, errors, and registered users."""

    local_address: str
    session_type: str
    session_state: str
    session_state_time: str
    session_rtt_ms: int
    session_rtt_time: str
    messages_in: int
    messages_out: int
    bytes_in: int
    bytes_out: int
    fatal_errors: int
    rcvd_unsupported: int
    rcvd_invalid_vrf: int
    rcvd_override: int
    rcvd_malformed: int
    sent_deferred: int
    sso_redundancy: str
    auth_type: str
    accepting_users: int
    user_count: int
    users: dict[RouterId, dict[InstanceId, dict[AddressFamily, dict[UserType, User]]]]
    users_without_id: dict[UserType, User]


class ShowLispSessionRlocResult(TypedDict, total=False):
    """Peer sessions optionally grouped by the report's router ID."""

    routers: dict[RouterId, dict[Endpoint, Peer]]
    peers: dict[Endpoint, Peer]


_LABELS = {
    "Local address": "local_address",
    "Session Type": "session_type",
    "SSO redundancy": "sso_redundancy",
    "Auth Type": "auth_type",
}
_COUNTERS = {
    "Fatal errors": "fatal_errors",
    "Rcvd unsupported": "rcvd_unsupported",
    "Rcvd invalid VRF": "rcvd_invalid_vrf",
    "Rcvd override": "rcvd_override",
    "Rcvd malformed": "rcvd_malformed",
    "Sent deferred": "sent_deferred",
    "Accepting Users": "accepting_users",
    "Users": "user_count",
}
_SPECIAL = (
    re.compile(
        r"Session State:\s+(?P<session_state>[^()]+?)"
        r"(?:\s+\((?P<session_state_time>[^()]+)\))?"
    ),
    re.compile(
        rf"Session RTT:\s+(?P<session_rtt_ms>{NUMBER})(?: ms)?"
        rf"(?:\s+\((?P<session_rtt_time>[^()]+)\))?"
    ),
    re.compile(
        rf"Messages in/out:\s+(?P<messages_in>{NUMBER})/(?P<messages_out>{NUMBER})"
    ),
    re.compile(rf"Bytes in/out:\s+(?P<bytes_in>{NUMBER})/(?P<bytes_out>{NUMBER})"),
)
_USER = re.compile(
    rf"(.+?)\s+(?:lisp (\d+) IID (\d+) AFI (\S+)|{PLACEHOLDER})"
    rf"\s+(?P<inbound>{NUMBER})/(?P<outbound>{NUMBER})(?:\s+(?P<state>.+))?"
)


def _user(peer: Peer, line: str) -> None:
    match = _USER.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid LISP session user: {line}")
    if match[2] is None:
        users = peer.setdefault("users_without_id", {})
    else:
        instances = peer.setdefault("users", {}).setdefault(match[2], {})
        users = instances.setdefault(match[3], {}).setdefault(match[4], {})
    entry = cast(User, values(match, numbers=("inbound", "outbound")))
    add(users, match[1], entry, line)


def _fields(line: str) -> Mapping[str, object]:
    for pattern in _SPECIAL:
        if match := pattern.fullmatch(line):
            return values(
                match,
                numbers=(
                    "session_rtt_ms",
                    "messages_in",
                    "messages_out",
                    "bytes_in",
                    "bytes_out",
                ),
            )
    return read_fields(
        [line], _LABELS | _COUNTERS, set(_COUNTERS.values()), strict=True
    )


def _peer(lines: list[str]) -> Peer:
    fields: dict[str, object] = {}
    peer = cast(Peer, fields)
    width = 0
    rows = iter(lines)
    for line in rows:
        if width:
            if len(line) >= width - 1 and not _USER.fullmatch(line):
                tail = next(rows, "")
                if not re.match(rf"(?:lisp|{PLACEHOLDER})\s", tail):
                    raise ValueError(f"Invalid LISP session user: {line}")
                line += " " + tail
            _user(peer, line)
        elif " ".join(line.split()) == "Type ID In/Out State":
            width = line.index("ID")
        else:
            for key, value in _fields(line).items():
                add(fields, key, value, line)
    if not peer:
        raise ValueError("Missing LISP peer information")
    return peer


@register(
    OS.CISCO_IOSXE,
    rf"show lisp session (?P<rloc>{IP_ADDRESS})",
    doc_template="show lisp session <rloc>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp (?P<lisp_id>\d+|all) session (?P<rloc>{IP_ADDRESS})",
    doc_template="show lisp <lisp-id> session <rloc>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp locator-table (?P<locator_table>{NAME}) session "
    rf"(?P<rloc>{IP_ADDRESS})",
    doc_template="show lisp locator-table <locator-table> session <rloc>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp vrf (?P<vrf>{NAME}) session (?P<rloc>{IP_ADDRESS})",
    doc_template="show lisp vrf <vrf> session <rloc>",
)
class ShowLispSessionRlocParser(
    BaseParser[ShowLispSessionRlocResult, "ShowLispSessionRlocResultWithNulls"]
):
    """Parse show lisp session <rloc> output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispSessionRlocResult:
        """Read per-peer details with or without a router banner."""
        result = ShowLispSessionRlocResult()
        for router, _, lines in sections(output):
            blocks = named_blocks(lines, re.compile(rf"Peer address:\s+({ENDPOINT})"))
            peers = {name: _peer(rows) for name, rows in blocks.items()}
            if router is None:
                result["peers"] = peers
            else:
                add(
                    result.setdefault("routers", {}),
                    router,
                    peers,
                    f"Output for router lisp {router}",
                )
        return result
