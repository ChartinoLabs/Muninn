"""Template inventory and individual templates on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.parsers.iosxe._switching import columns
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_template import ShowTemplateResultWithNulls

TemplateName = Annotated[str, SchemaDoc("Template name.")]
_INTERFACES = rf"{INTERFACE_NAME}(?:\s+{INTERFACE_NAME})*"


class Template(TypedDict):
    """A template with its optional bindings and nested templates."""

    template_class: NotRequired[str]
    type: NotRequired[str]
    bound_interfaces: NotRequired[list[str]]
    nested_templates: NotRequired[list[str]]


class ShowTemplateResult(TypedDict):
    """Templates by name."""

    templates: dict[TemplateName, Template]


def template_row(lines: Lines, header: str) -> tuple[str, str, str]:
    """Read three template columns, allowing a long first column to wrap."""
    starts = tuple(m.start() for m in re.finditer(r"\S+", header))
    row = lines.expect(r"(?!BOUND:|NESTED TEMPLATE:).+")[0]
    if len(row) >= starts[1] - 1 and " " not in row:
        following = lines.take(r"\S+\s+\S+")
        if not following:
            raise ValueError(f"Missing columns for template: {row}")
        row = row.ljust(starts[1] - 1) + " " + following[0]
    # A full-width name can abut its source without a separating space.
    tokens = row.split()
    if len(tokens) == 2 and len(tokens[0]) > starts[1] and not row.startswith(" "):
        row = row[: starts[1]] + " " + row[starts[1] :]
        tokens = row.split()
    if len(tokens) == 3 and len(tokens[0]) >= starts[1]:
        first, second, third = tokens
    else:
        first, second, third = columns(row, starts)
    if (not first and not header.startswith("Method")) or not (second or third):
        raise ValueError(f"Invalid template row: {row}")
    return first, second, third


def _bindings(lines: Lines, template: Template) -> None:
    while bound := lines.take(rf"BOUND:\s+({_INTERFACES})"):
        names = bound[1].split()
        while continuation := lines.take(_INTERFACES):
            names.extend(continuation[0].split())
        for name in names:
            interface = canonical_interface_name(name, os=OS.CISCO_IOSXE)
            interfaces = template.setdefault("bound_interfaces", [])
            if interface in interfaces:
                raise ValueError(f"Duplicate template binding: {name}")
            interfaces.append(interface)
    while nested := lines.take(r"NESTED TEMPLATE:\s+(\S+)"):
        children = template.setdefault("nested_templates", [])
        if nested[1] in children:
            raise ValueError(f"Duplicate nested template: {nested[0]}")
        children.append(nested[1])


@register(
    OS.CISCO_IOSXE,
    r"show template (?P<template>[^\s|]+)",
    doc_template="show template <template>",
)
@register(OS.CISCO_IOSXE, "show template")
class ShowTemplateParser(BaseParser[ShowTemplateResult, "ShowTemplateResultWithNulls"]):
    """Parse 'show template' with or without a name."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowTemplateResult:
        """Collect each template and its continuation lines."""
        lines = Lines(command_body(output, "show template(?: .+)?"))
        header = lines.expect(r"Template\s+Class\s+Type")[0]
        lines.expect(r"-+\s+-+\s+-+")
        result: ShowTemplateResult = {"templates": {}}
        while lines.rows:
            name, kind, origin = template_row(lines, header)
            template: Template = {}
            if has_value(kind):
                template["template_class"] = kind
            if has_value(origin):
                template["type"] = origin
            add(result["templates"], name, template, name)
            _bindings(lines, template)
        if not result["templates"]:
            raise ValueError("No templates found")
        return result
