"""Parser for Junos 'show ldp database session' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._mpls_fields import insert, junos_lines, store_fields
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import (
    LdpPeerId,
    Prefix,
    SchemaDoc,
)
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_ldp_database_session import (
        ShowLdpDatabaseSessionResultWithNulls,
    )


class LabelBinding(TypedDict):
    """A prefix can be present without an assigned label."""

    label: NotRequired[int | str]


class LabelDatabase(TypedDict):
    """Reported label count and label bindings by prefix."""

    labels_received: NotRequired[int]
    labels_advertised: NotRequired[int]
    labels: dict[Prefix, LabelBinding]


class DatabaseSession(TypedDict, total=False):
    """Input and output databases for one label space pair."""

    input: LabelDatabase
    output: LabelDatabase


LocalId = Annotated[str, SchemaDoc("Local LDP router ID and label space ID.")]


class ShowLdpDatabaseSessionResult(TypedDict):
    """Session databases keyed by local and peer LDP identifiers."""

    sessions: dict[LocalId, dict[LdpPeerId, DatabaseSession]]


_HEADER = re.compile(
    rf"(Input|Output) label database,\s+({IPV4_ADDRESS}:\d+)--({IPV4_ADDRESS}:\d+)"
)
_BINDING = re.compile(rf"(\S+)\s+({IPV4_PREFIX})")


def _database(lines: list[str], direction: str) -> LabelDatabase:
    counter = "received" if direction == "Input" else "advertised"
    database = LabelDatabase(labels={})
    if lines and (
        match := re.fullmatch(
            rf"Labels {counter}:\s+(?P<labels_{counter}>.+)", lines[0]
        )
    ):
        store_fields(cast(dict[str, object], database), match, LabelDatabase)
        lines = lines[1:]
    if not lines or lines[0].split() != ["Label", "Prefix"]:
        raise ValueError(f"Missing label table: {lines}")
    if len(lines) == 1 and database.get(f"labels_{counter}") != 0:
        raise ValueError(f"Missing label bindings: {lines}")
    for line in lines[1:]:
        row = _BINDING.fullmatch(line)
        if not row:
            raise ValueError(f"Invalid label binding: {line}")
        binding = LabelBinding()
        if populated(row[1]):
            binding["label"] = int(row[1]) if row[1].isdecimal() else row[1]
        insert(database["labels"], row[2], binding, line)
    return database


@register(
    OS.JUNIPER_JUNOS,
    r"show ldp database (?P<address>[\dA-Fa-f.:]+)",
    doc_template="show ldp database <address>",
)
@register(
    OS.JUNIPER_JUNOS,
    r"show ldp database session (?P<address>[\dA-Fa-f.:]+)",
    doc_template="show ldp database session <address>",
)
class ShowLdpDatabaseSessionParser(
    BaseParser[ShowLdpDatabaseSessionResult, "ShowLdpDatabaseSessionResultWithNulls"]
):
    """Parse Junos 'show ldp database session' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowLdpDatabaseSessionResult:
        """Keep each direction and its label bindings separate."""
        lines = junos_lines(output, r"show ldp database (?:session )?\S+")
        sessions: dict[str, dict[str, DatabaseSession]] = {}
        index = 0
        while index < len(lines):
            line = lines[index]
            if not (header := _HEADER.fullmatch(line)):
                raise ValueError(f"Invalid LDP database header: {line}")
            direction, local, peer = header.groups()
            session = sessions.setdefault(local, {}).setdefault(peer, {})
            if direction.lower() in session:
                raise ValueError(f"Duplicate database: {line}")
            index += 1
            start = index
            while index < len(lines) and not _HEADER.fullmatch(lines[index]):
                index += 1
            database = _database(lines[start:index], direction)
            if direction == "Input":
                session["input"] = database
            else:
                session["output"] = database
        if not sessions:
            raise ValueError("No LDP database found")
        return ShowLdpDatabaseSessionResult(sessions=sessions)
