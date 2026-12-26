"""Parse IOS-XE show access-list fqdn client output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc, SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_access_list_fqdn_client import (
        ShowAccessListFqdnClientResultWithNulls,
    )


FqdnName = Annotated[str, SchemaDoc("Registered FQDN or wildcard pattern.")]
AclName = Annotated[
    str, SchemaDoc("ACL name as printed, including any redirect suffix.")
]


class AclClient(TypedDict):
    """FQDN reference in one access control entry."""

    position: NotRequired[str]
    next_resolved_ace_sequence: NotRequired[int]


class FqdnClients(TypedDict):
    """Reported client count and references by ACL and ACE."""

    client_count: NotRequired[int]
    acls: dict[AclName, dict[SequenceNumber, AclClient]]


class ShowAccessListFqdnClientResult(TypedDict):
    """ACL clients with or without address family headings."""

    address_families: NotRequired[dict[AddressFamily, dict[FqdnName, FqdnClients]]]
    fqdns: NotRequired[dict[FqdnName, FqdnClients]]


def _clients(lines: Lines, count: str | None) -> FqdnClients:
    group = FqdnClients(acls={})
    if count:
        group["client_count"] = int(count)
    while acl := lines.take(r"ACL:\s+(\S+)"):
        ace = lines.expect(r"ACE:\s+(\d+)")
        client = AclClient()
        if position := lines.value(r"Position:\s+(.+)"):
            client["position"] = position
        if (seq := lines.number(r"Next resolved ACE seq:\s+(.+)")) is not None:
            client["next_resolved_ace_sequence"] = seq
        add(group["acls"].setdefault(acl[1], {}), ace[1], client, ace[0])
    lines.expect("-+")
    if not group["acls"] and group.get("client_count") != 0:
        raise ValueError("Missing ACL clients")
    return group


@register(OS.CISCO_IOSXE, "show access-list fqdn client")
class ShowAccessListFqdnClientParser(
    BaseParser[
        ShowAccessListFqdnClientResult, "ShowAccessListFqdnClientResultWithNulls"
    ]
):
    """Parse show access-list fqdn client on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowAccessListFqdnClientResult:
        """Read the CLI output."""
        lines = Lines(output, "show access-list fqdn client")
        result = ShowAccessListFqdnClientResult()
        while lines.next_line:
            lines.expect(r"\++")
            if scoped := lines.take(rf"(\S+?):(\S+) - {NUMBER} ACL client\(s\)"):
                names = result.setdefault("address_families", {}).setdefault(
                    scoped[1], {}
                )
                add(names, scoped[2], _clients(lines, scoped[3]), scoped[0])
            else:
                row = lines.expect(rf"FQDN (\S+), {NUMBER} ACL client\(s\)")
                add(
                    result.setdefault("fqdns", {}),
                    row[1],
                    _clients(lines, row[2]),
                    row[0],
                )
        return result
