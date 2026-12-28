"""Parse IOS-XE LISP extranet output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add
from ._lisp_reports import NAME, NUMBERED_INSTANCE, SCOPE_NAME
from ._lisp_tables import InstanceId, lisp_lines
from ._security import NUMBER, PLACEHOLDER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_extranet import ShowLispExtranetResultWithNulls


Role = Annotated[str, SchemaDoc("Provider or subscriber role.")]
Source = Annotated[str, SchemaDoc("Extranet policy source.")]


class Policy(TypedDict):
    """Policy source with or without individual EID prefixes."""

    eid_prefixes: NotRequired[list[str]]


class PolicyTable(TypedDict):
    """Extranet policies by role, instance, and source."""

    roles: dict[Role, dict[InstanceId, dict[Source, Policy]]]
    total_entries: NotRequired[int]


class ShowLispExtranetResult(TypedDict):
    """Extranet tables by home instance."""

    home_instances: dict[InstanceId, PolicyTable]


def _policy_table(lines: Lines) -> PolicyTable:
    lines.expect(r"Prov/Sub\s+Source\s+InstID\s+EID prefix")
    roles: dict[str, dict[str, dict[str, Policy]]] = {}
    while not lines.next_line.startswith("Total entries:"):
        row = lines.expect(rf"(\S+)\s+(.+?)\s+(\d+)(?:\s+(?:(\S+/\d+)|{PLACEHOLDER}))?")
        sources = roles.setdefault(row[1], {}).setdefault(row[3], {})
        if row[2] not in sources:
            sources[row[2]] = {}
        elif not row[4] or "eid_prefixes" not in sources[row[2]]:
            raise ValueError(f"Repeated policy: {row[0]}")
        if row[4]:
            prefixes = sources[row[2]].setdefault("eid_prefixes", [])
            if row[4] in prefixes:
                raise ValueError(f"Duplicate prefix: {row[0]}")
            prefixes.append(row[4])
    table: PolicyTable = {"roles": roles}
    if total := lines.expect(rf"Total entries: {NUMBER}")[1]:
        table["total_entries"] = int(total)
    return table


@register(
    OS.CISCO_IOSXE,
    rf"show lisp all extranet (?P<extranet_name>{SCOPE_NAME}) {NUMBERED_INSTANCE}",
    doc_template="show lisp all extranet <extranet-name> instance-id <instance-id>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp extranet (?P<extranet_name>{NAME}) instance-id "
    r"(?P<instance_id>\d+|\*)",
    doc_template="show lisp extranet <extranet-name> instance-id <instance-id>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp (?P<lisp_id>\d+) extranet (?P<extranet_name>{NAME}) "
    r"instance-id (?P<instance_id>\d+|\*)",
    doc_template="show lisp <lisp-id> extranet <extranet-name> instance-id "
    r"<instance-id>",
)
class ShowLispExtranetParser(
    BaseParser[ShowLispExtranetResult, "ShowLispExtranetResultWithNulls"]
):
    """Parse LISP extranet reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispExtranetResult:
        """Read the reported LISP extranet."""
        lines = lisp_lines(output)
        homes: dict[str, PolicyTable] = {}
        while lines.rows:
            lines.expect("LISP Extranet policy table")
            iid = lines.expect(r"Home Instance ID: (\d+)")
            add(homes, iid[1], _policy_table(lines), iid[0])
        return {"home_instances": homes}
