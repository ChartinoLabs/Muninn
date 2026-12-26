"""Parse IOS-XE show mdns-sd service-policy association role output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._l2vpn import match_columns
from muninn.parsers.iosxe._multicast import CELL, counter, table_rows, unset
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mdns_sd_service_policy_association_role import (
        ShowMdnsSdServicePolicyAssociationRoleResultWithNulls,
    )


ClientMac = Annotated[str, SchemaDoc("Client MAC address.")]


class RolePolicy(TypedDict, total=False):
    """Service policy, location group, and role for a client."""

    service_policy: str
    lg_id: int
    role: str


class ShowMdnsSdServicePolicyAssociationRoleResult(TypedDict):
    """Role policy associations by client MAC address."""

    clients: dict[ClientMac, RolePolicy]


@register(OS.CISCO_IOSXE, "show mdns-sd service-policy association role")
class ShowMdnsSdServicePolicyAssociationRoleParser(
    BaseParser[
        ShowMdnsSdServicePolicyAssociationRoleResult,
        "ShowMdnsSdServicePolicyAssociationRoleResultWithNulls",
    ]
):
    """Parse show mdns-sd service-policy association role."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowMdnsSdServicePolicyAssociationRoleResult:
        """Read one association per client."""
        lines = cli_lines(output)
        if not lines or not re.fullmatch(r"=+ Role policy association =+", lines[0]):
            raise ValueError(f"Expected role policy association: {lines[:1]}")
        clients: dict[str, RolePolicy] = {}
        heading = "Mac Service-policy Lg-Id Role"
        rows = table_rows(lines[1:], heading)
        starts = [lines[1].index(label) for label in heading.split()]
        pattern = re.compile(rf"({MAC_ADDRESS})\s+({CELL})\s+({CELL})\s+({CELL})")
        for line in rows:
            # Restore padding if the identifier is the only populated cell.
            row = match_columns(pattern, line.ljust(starts[1]), starts)
            policy = RolePolicy()
            if not unset(row[2]):
                policy["service_policy"] = row[2]
            if (lg_id := counter(row[3], line)) is not None:
                policy["lg_id"] = lg_id
            if not unset(row[4]):
                policy["role"] = row[4]
            add(clients, row[1], policy, line)
        return {"clients": clients}
