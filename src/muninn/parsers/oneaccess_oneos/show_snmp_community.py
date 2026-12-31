"""Parse OneAccess OneOS 'show snmp community' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    blocks,
    insert,
    lines,
    present,
    require,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_snmp_community import (
        ShowSnmpCommunityResultWithNulls,
    )

Mode = Annotated[str, SchemaDoc("SNMP community access mode.")]
Community = Annotated[str, SchemaDoc("SNMP community name.")]


class ShowSnmpCommunityResult(TypedDict):
    """Communities and access lists by access mode."""

    communities: dict[Mode, dict[Community, list[str]]]


@register(OS.ONEACCESS_ONEOS, "show snmp community")
class ShowSnmpCommunityParser(
    BaseParser[ShowSnmpCommunityResult, "ShowSnmpCommunityResultWithNulls"]
):
    """Parse 'show snmp community'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SNMP})

    @classmethod
    def parse(cls, output: str) -> ShowSnmpCommunityResult:
        """Read communities and access lists by access mode."""
        result = ShowSnmpCommunityResult(communities={})
        for head, rows in blocks(
            lines(output, cls.command), r"SNMP (\S+) community:\s*(\S+)"
        ):
            acls = []
            for row in rows:
                value = require(r"SNMP access control lists\s*:\s*(.*)", row)[1]
                if present(value):
                    acls.extend(value.split())
            insert(
                result["communities"].setdefault(head[1], {}), head[2], acls, head[0]
            )
        return result
