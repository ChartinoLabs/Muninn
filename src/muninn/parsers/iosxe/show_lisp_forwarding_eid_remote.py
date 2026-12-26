"""Parse IOS-XE LISP forwarding eid remote output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import (
    Prefix,
)
from muninn.tags import ParserTag

from ._fields import CELL, add, blocks, number_fields
from ._lisp_reports import IP_AF, IP_PREFIX, aligned, lines, values
from ._lisp_tables import PRIORITY_WEIGHT

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_forwarding_eid_remote import (
        ShowLispForwardingEidRemoteResultWithNulls,
    )


class ForwardingEntry(TypedDict):
    """Forwarding action, locator bits, encapsulation IID, and traffic counters."""

    fwd_action: NotRequired[str]
    locator_status_bits: NotRequired[str]
    encap_iid: NotRequired[str]
    packets: NotRequired[int]
    bytes: NotRequired[int]


class ShowLispForwardingEidRemoteResult(TypedDict):
    """Forwarding entries keyed by remote EID prefix."""

    prefixes: dict[Prefix, ForwardingEntry]


_COLUMNS = "Prefix Fwd action Locator status bits encap_iid"
_ROW = (
    rf"({IP_PREFIX})\s+(?P<fwd_action>{CELL})\s+(?P<locator_status_bits>{CELL})\s+"
    rf"(?P<encap_iid>{CELL})"
)
_TRAFFIC = re.compile(rf"packets/bytes\s+{PRIORITY_WEIGHT}")


@register(
    OS.CISCO_IOSXE,
    rf"show lisp instance-id (?P<instance_id>\d+) {IP_AF} forwarding eid remote",
    doc_template="show lisp instance-id <instance-id> <address-family> forwarding "
    "eid remote",
)
class ShowLispForwardingEidRemoteParser(
    BaseParser[
        ShowLispForwardingEidRemoteResult, "ShowLispForwardingEidRemoteResultWithNulls"
    ]
):
    """Parse LISP forwarding eid remote reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispForwardingEidRemoteResult:
        """Read remote IP EID forwarding entries."""
        rows = lines(output)
        if not rows or " ".join(rows[0].split()) != _COLUMNS:
            raise ValueError(f"Expected forwarding columns: {rows[:1]}")
        prefixes: dict[str, ForwardingEntry] = {}
        for m, body in blocks(list(aligned(rows[1:], rows[0], _ROW)), _ROW):
            fields = values(m)
            if body:
                traffic = _TRAFFIC.fullmatch(body[0])
                if not traffic or len(body) != 1:
                    raise ValueError(f"Invalid forwarding counters: {body}")
                fields.update(number_fields(traffic, "packets", "bytes"))
            add(prefixes, m[1], cast(ForwardingEntry, fields), m[0])
        if not prefixes:
            raise ValueError("Missing forwarding entries")
        return {"prefixes": prefixes}
