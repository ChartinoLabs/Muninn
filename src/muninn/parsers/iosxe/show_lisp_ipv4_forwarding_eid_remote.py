"""Parse IOS-XE LISP remote IPv4 EID forwarding entries."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add, blocks
from muninn.parsers.iosxe._lisp_instance import (
    INSTANCE,
    PAIR,
    counts,
    lines,
    table_rows,
    values,
)
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv4_forwarding_eid_remote import (
        LispIpv4ForwardingEidRemoteResultWithNulls,
    )


class ForwardingEntry(TypedDict):
    """Forwarding action, locator bits, encapsulation IID, and traffic counters."""

    fwd_action: NotRequired[str]
    locator_status_bits: NotRequired[str]
    encap_iid: NotRequired[str]
    packets: NotRequired[int]
    bytes: NotRequired[int]


class LispIpv4ForwardingEidRemoteResult(TypedDict):
    """Forwarding entries keyed by remote EID prefix."""

    prefixes: dict[Prefix, ForwardingEntry]


_COLUMNS = "Prefix Fwd action Locator status bits encap_iid"
_ROW = rf"({IPV4_PREFIX})\s+({CELL})\s+({CELL})\s+({CELL})"
_TRAFFIC = re.compile(rf"packets/bytes\s+{PAIR}")


@register(
    OS.CISCO_IOSXE,
    rf"show lisp {INSTANCE} ipv4 forwarding eid remote",
    doc_template="show lisp instance-id <instance-id> ipv4 forwarding eid remote",
)
class ShowLispIpv4ForwardingEidRemoteParser(
    BaseParser[
        LispIpv4ForwardingEidRemoteResult, "LispIpv4ForwardingEidRemoteResultWithNulls"
    ]
):
    """Parse LISP remote IPv4 EID forwarding entries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> LispIpv4ForwardingEidRemoteResult:
        """Read remote IPv4 EID forwarding entries."""
        rows = lines(output)
        if not rows or " ".join(rows[0].split()) != _COLUMNS:
            raise ValueError(f"Expected forwarding columns: {rows[:1]}")
        prefixes: dict[str, ForwardingEntry] = {}
        for m, body in blocks(list(table_rows(rows, re.compile(_ROW))), _ROW):
            fields: dict[str, object] = dict(
                values(fwd_action=m[2], locator_status_bits=m[3], encap_iid=m[4])
            )
            if body:
                traffic = _TRAFFIC.fullmatch(body[0])
                if not traffic or len(body) != 1:
                    raise ValueError(f"Invalid forwarding counters: {body}")
                fields.update(counts(body[0], packets=traffic[1], bytes=traffic[2]))
            add(prefixes, m[1], cast(ForwardingEntry, fields), m[0])
        if not prefixes:
            raise ValueError("Missing forwarding entries")
        return {"prefixes": prefixes}
