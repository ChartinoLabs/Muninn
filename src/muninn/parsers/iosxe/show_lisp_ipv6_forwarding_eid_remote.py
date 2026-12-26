"""Parse IOS-XE LISP IPv6 forwarding eid remote output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._lisp_eid import (
    PREFIX,
    fields,
    lines,
    table,
    values,
)
from muninn.parsers.iosxe._routing import blocks
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv6_forwarding_eid_remote import (
        ShowLispIpv6ForwardingEidRemoteResultWithNulls,
    )


class ForwardingEntry(TypedDict):
    """Forwarding action, locator bits, and traffic for a remote EID."""

    fwd_action: NotRequired[str]
    locator_status_bits: NotRequired[str]
    encap_iid: NotRequired[str]
    packets: NotRequired[int]
    bytes: NotRequired[int]


class ShowLispIpv6ForwardingEidRemoteResult(TypedDict):
    """Remote forwarding entries by IPv6 prefix."""

    prefixes: dict[Prefix, ForwardingEntry]


_HEADER = "Prefix Fwd action Locator status bits encap_iid"
_ROW = re.compile(
    rf"({PREFIX}) (?P<fwd_action>\S+) (?P<locator_status_bits>\S+) (?P<encap_iid>\S+)"
)


@register(
    OS.CISCO_IOSXE,
    r"show lisp instance-id (?P<instance_id>\d+) ipv6 forwarding eid remote",
    doc_template="show lisp instance-id <instance-id> ipv6 forwarding eid remote",
)
class ShowLispIpv6ForwardingEidRemoteParser(
    BaseParser[
        ShowLispIpv6ForwardingEidRemoteResult,
        "ShowLispIpv6ForwardingEidRemoteResultWithNulls",
    ]
):
    """Read LISP IPv6 forwarding eid remote reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv6ForwardingEidRemoteResult:
        """Attach the packets and bytes counters to the preceding prefix."""
        prefixes: dict[str, ForwardingEntry] = {}
        rows = table(lines(output), _HEADER)
        for match, details in blocks(rows, _ROW):
            data = values(match)
            data.update(
                fields(
                    details,
                    (rf"packets/bytes (?P<packets>{NUMBER})/(?P<bytes>{NUMBER})",),
                    numbers=("packets", "bytes"),
                )
            )
            add(prefixes, match[1], cast(ForwardingEntry, data), match[0])
        return {"prefixes": prefixes}
