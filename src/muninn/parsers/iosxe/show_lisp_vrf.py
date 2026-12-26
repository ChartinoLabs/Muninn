"""Parse IOS-XE show lisp vrf <vrf> output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    blocks,
    cli_lines,
)
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._lisp_reports import NAME, values
from ._lisp_tables import InstanceId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_vrf import ShowLispVrfResultWithNulls


UserName = Annotated[str, SchemaDoc("LISP topology user.")]


class User(TypedDict, total=False):
    """Topology registration counters."""

    top_id: int
    lock_count: int
    rib_watch_count: int


class Topology(TypedDict, total=False):
    """State and registrations for one topology."""

    state: str
    topoid: str
    locks: int
    rib: str
    instances: dict[InstanceId, dict[UserName, User]]


class Vrf(TypedDict, total=False):
    """VRF properties and address family topologies."""

    id: str
    state: str
    users: str
    topologies: dict[AddressFamily, Topology]


class ShowLispVrfResult(TypedDict):
    """LISP VRF information."""

    vrfs: dict[VrfName, Vrf]


_VRF = rf"vrf (\S+) ID (?P<id>{CELL}) (?P<state>{CELL}) users(?:\s+(?P<users>.+))?"
_TOPOLOGY = (
    rf"Topology (\S+) (?P<state>{CELL}), topoid (?P<topoid>{CELL}), "
    rf"locks (?P<locks>{CELL}), RIB (?P<rib>.+)"
)
_USER = re.compile(
    rf"User (\S+), top ID (?P<top_id>{CELL}), IID (\d+), "
    rf"lock count (?P<lock_count>{CELL}), RIB watch count (?P<rib_watch_count>{CELL})"
)


def _topology(header: re.Match[str], rows: list[str]) -> Topology:
    topology = cast(Topology, values(header, numbers=("locks",)))
    for line in rows:
        match = _USER.fullmatch(line)
        if not match:
            raise ValueError(f"Invalid LISP topology user: {line}")
        users = topology.setdefault("instances", {}).setdefault(match[3], {})
        entry = cast(
            User, values(match, numbers=("top_id", "lock_count", "rib_watch_count"))
        )
        add(users, match[1], entry, line)
    return topology


@register(
    OS.CISCO_IOSXE,
    rf"show lisp vrf (?P<vrf>{NAME})",
    doc_template="show lisp vrf <vrf>",
)
class ShowLispVrfParser(BaseParser[ShowLispVrfResult, "ShowLispVrfResultWithNulls"]):
    """Parse show lisp vrf <vrf> output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispVrfResult:
        """Parse topology and user details under each VRF."""
        vrfs: dict[str, Vrf] = {}
        for header, rows in blocks(cli_lines(output), _VRF):
            vrf = cast(Vrf, values(header))
            for topology, users in blocks(rows, _TOPOLOGY):
                add(
                    vrf.setdefault("topologies", {}),
                    topology[1],
                    _topology(topology, users),
                    topology[0],
                )
            add(vrfs, header[1], vrf, header[0])
        if not vrfs:
            raise ValueError("Missing LISP VRF")
        return {"vrfs": vrfs}
