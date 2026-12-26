"""Parse IOS-XE LISP named service publishers."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._lisp_eid import (
    SCOPED,
    SCOPED_DOC,
    aligned,
    expect,
    lines,
    present,
)
from muninn.patterns import IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_named_services_publisher import (
        ShowLispNamedServicesPublisherResultWithNulls,
    )


PublisherAddress = Annotated[str, SchemaDoc("Publisher IP address.")]


class Publisher(TypedDict, total=False):
    """Publisher reachability and session status."""

    state: str
    session: str
    type: str
    pubsub_state: str


class ShowLispNamedServicesPublisherResult(TypedDict):
    """LISP publishers keyed by address."""

    publishers: dict[PublisherAddress, Publisher]


def _publisher(row: str, has_type: bool) -> tuple[str, Publisher]:
    cells = row.split()
    if len(cells) != 4 + int(has_type) or not IPV4_ADDRESS_RE.fullmatch(cells[0]):
        raise ValueError(f"Invalid publisher: {row}")
    address, state, session, *types, pubsub = cells
    entry = Publisher()
    if present(state):
        entry["state"] = state
    if present(session):
        entry["session"] = session
    if types and present(types[0]):
        entry["type"] = types[0]
    if present(pubsub):
        entry["pubsub_state"] = pubsub
    return address, entry


@register(
    OS.CISCO_IOSXE,
    SCOPED + r" named-services publisher",
    doc_template=SCOPED_DOC + " named-services publisher",
)
class ShowLispNamedServicesPublisherParser(
    BaseParser[
        ShowLispNamedServicesPublisherResult,
        "ShowLispNamedServicesPublisherResultWithNulls",
    ]
):
    """Parse LISP named service publishers."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispNamedServicesPublisherResult:
        """Use the column heading to identify the optional Type column."""
        rows = lines(output)
        expect(rows, "LISP Publisher Information")
        if rows and rows[0].strip().startswith("Type:"):
            expect(rows, "Type: L = Local CP, T = Transit CP, S = Service CP")
        if rows and " ".join(rows[0].split()).startswith("I ="):
            expect(rows, "I = IID PubSub, P = Policy/EID PubSub")
        columns = rows[0] if rows else ""
        header = expect(rows, "Publisher State Session (Type )?PubSub State")
        result = ShowLispNamedServicesPublisherResult(publishers={})
        pattern = r"\S+" + r" \S+" * (3 + int(bool(header[1])))
        for row in aligned(rows, columns, pattern):
            address, entry = _publisher(row, bool(header[1]))
            add(result["publishers"], address, entry, row)
        if not result["publishers"]:
            raise ValueError("Missing LISP publisher rows")
        return result
