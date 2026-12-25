"""IOS-XE service template policies."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_service_template import (
        ShowServiceTemplateResultWithNulls,
    )


PolicyName = Annotated[str, SchemaDoc("Service template policy name.")]


class Policy(TypedDict):
    """A policy and its description, when present."""

    policy_name: str
    description: NotRequired[str]


class ShowServiceTemplateResult(TypedDict):
    """Service template policies keyed by name."""

    policies: dict[PolicyName, Policy]


@register(OS.CISCO_IOSXE, "show service-template")
class ShowServiceTemplateParser(
    BaseParser[ShowServiceTemplateResult, "ShowServiceTemplateResultWithNulls"]
):
    """Parse 'show service-template'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowServiceTemplateResult:
        """Read service policies, omitting placeholder descriptions."""
        body = command_body(output, "#?show service-template")
        rows = [line.expandtabs() for line in body.splitlines() if line.strip()]
        header = (
            re.fullmatch(r"Policy Name\s+(Description)\s*", rows[0]) if rows else None
        )
        if not header or len(rows) < 2 or not re.fullmatch(r"=+\s*", rows[1]):
            raise ValueError(f"Invalid policy table: {rows[:2]}")
        width = header.start(1)
        result: ShowServiceTemplateResult = {"policies": {}}
        data = iter(rows[2:])
        for row in data:
            row = row.lstrip()
            name = row.split()[0]
            if len(name) == len(row) and len(name) >= width:
                continuation = next(data, "")
                if not continuation.startswith(" " * width):
                    raise ValueError(f"Missing description column: {row}")
                description = continuation.strip()
            elif len(name) > width and not row[len(name) :].strip():
                name, description = row[:width], row[width:].strip()
            elif len(row) >= width and not row[len(name) : width].strip():
                description = row[len(name) :].strip()
            else:
                raise ValueError(f"Invalid service policy: {row}")
            policy = Policy(policy_name=name)
            if has_value(description):
                policy["description"] = description
            add(result["policies"], name, policy, row)
        if not result["policies"]:
            raise ValueError("No service policies")
        return result
