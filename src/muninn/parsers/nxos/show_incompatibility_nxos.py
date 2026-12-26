"""Parse NX-OS 'show incompatibility nxos <image>' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import insert, lines
from ._tables import blocks, check_new, fields

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_incompatibility_nxos import (
        ShowIncompatibilityNxosResultWithNulls,
    )


ServiceName = Annotated[str, SchemaDoc("Service reporting the incompatibility.")]
CapabilityName = Annotated[str, SchemaDoc("Incompatible capability.")]


class Issue(TypedDict, total=False):
    """Configuration description and remediation printed by the check."""

    number: int
    description: str
    capability_requirement: str
    enable_disable_command: str


class Check(TypedDict):
    """Incompatible capabilities grouped by service."""

    location: NotRequired[str]
    services: dict[ServiceName, dict[CapabilityName, Issue]]


class ShowIncompatibilityNxosResult(TypedDict, total=False):
    """Configuration and dynamic compatibility checks."""

    configurations: Check
    dynamic: Check


_CHECK = r"Checking (incompatible configuration\(s\)|dynamic incompatibilities):"
_LOCATION = (
    r"The following configurations on (\S+) are incompatible with the system image"
)
_ISSUE = r"(\d+)\) Service : (\S+) , Capability : (\S+)"
_FIELDS = (
    r"Description : (?P<description>.+)",
    r"Capability requirement : (?P<capability_requirement>.+)",
    r"Enable/Disable command : (?P<enable_disable_command>.+)",
)


def _check(rows: list[str]) -> Check:
    check = Check(services={})
    if rows[:1] == ["No incompatible configurations"]:
        if len(rows) > 1:
            raise ValueError(f"Unexpected incompatibility: {rows[1]}")
        return check
    if not rows or not (match := re.fullmatch(_LOCATION, rows[0])):
        raise ValueError(f"Missing check location: {rows[:1]}")
    check["location"] = match[1]
    for header, body in blocks(rows[1:], _ISSUE):
        issue = Issue(number=int(header[1]))
        for line in body:
            if not fields(line, _FIELDS, issue, set()):
                raise ValueError(f"Invalid incompatibility: {line}")
        insert(check["services"].setdefault(header[2], {}), header[3], issue, header[0])
    return check


@register(
    OS.CISCO_NXOS,
    r"show incompatibility nxos (?P<image>[^\s|]+)",
    doc_template="show incompatibility nxos <image>",
)
class ShowIncompatibilityNxosParser(
    BaseParser[ShowIncompatibilityNxosResult, "ShowIncompatibilityNxosResultWithNulls"]
):
    """Parse show incompatibility nxos <image> on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIncompatibilityNxosResult:
        """Read the CLI output."""
        result = ShowIncompatibilityNxosResult()
        for header, body in blocks(
            lines(output, r"show incompatibility nxos \S+"), _CHECK
        ):
            key = (
                "dynamic"
                if header[1] == "dynamic incompatibilities"
                else "configurations"
            )
            check_new(result, key, header[0])
            result[key] = _check(body)
        return result
