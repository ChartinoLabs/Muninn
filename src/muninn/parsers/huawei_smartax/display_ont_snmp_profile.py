"""Parse Huawei SmartAX display ont snmp-profile output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    OntId,
    insert,
    lines,
    match,
    number,
    present,
    table,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_ont_snmp_profile import (
        DisplayOntSnmpProfileResultWithNulls,
    )


class Profile(TypedDict, total=False):
    """SNMP profile attached to an ONT."""

    snmp_profile_id: int
    snmp_profile_name: str


class DisplayOntSnmpProfileResult(TypedDict):
    """SNMP profile per ONT."""

    onts: dict[OntId, Profile]


@register(
    OS.HUAWEI_SMARTAX,
    r"display ont snmp-profile (?P<port>\d+) all",
    doc_template="display ont snmp-profile <port> all",
)
class DisplayOntSnmpProfileParser(
    BaseParser[DisplayOntSnmpProfileResult, "DisplayOntSnmpProfileResultWithNulls"]
):
    """Parse display ont snmp-profile."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SNMP})

    @classmethod
    def parse(cls, output: str) -> DisplayOntSnmpProfileResult:
        """Read the reported ont snmp profile data."""
        onts: dict[str, Profile] = {}
        for row in table(lines(output), "ONT ID SNMP profile ID SNMP profile name"):
            found = match(r"(\d+)\s+(\S+)(?:\s+(.+))?", row)
            profile = Profile()
            if present(found[2]):
                profile["snmp_profile_id"] = number(found[2], row)
            if found[3] and present(found[3]):
                profile["snmp_profile_name"] = found[3]
            insert(onts, found[1], profile, row)
        return {"onts": onts}
