"""Parse IOS-XE show auto configuration template builtin output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_auto_configuration_template_builtin import (
        ShowAutoConfigurationTemplateBuiltinResultWithNulls,
    )

TemplateName = Annotated[str, SchemaDoc("Built-in interface template name.")]


class InterfaceTemplate(TypedDict):
    """Configuration commands in the order printed, including exit."""

    definition: list[str]


class ShowAutoConfigurationTemplateBuiltinResult(TypedDict):
    """Built-in interface templates by name."""

    templates: dict[TemplateName, InterfaceTemplate]


_DEFINITION_LINE = (
    r"switchport (?:mode|block) \S+"
    rf"|switchport port-security(?: maximum {NUMBER}(?: vlan \S+)?"
    r"| aging (?:time|type) \S+| violation \S+)?"
    r"|spanning-tree (?:portfast|bpduguard \S+)"
    r"|service-policy \S+ \S+"
    rf"|load-interval {NUMBER}"
    r"|storm-control (?:\S+ level \S+ \S+|action \S+)"
    rf"|ip dhcp snooping limit rate {NUMBER}"
)


def _definition(lines: Lines) -> list[str]:
    first = lines.expect(rf"Template Definition:\s*({_DEFINITION_LINE})")
    commands = [first[1]]
    while row := lines.take(_DEFINITION_LINE):
        commands.append(row[0])
    commands.append(lines.expect("exit")[0])
    return commands


@register(
    OS.CISCO_IOSXE,
    r"show auto configuration template builtin (?P<template_name>[^\s|]+)",
    doc_template="show auto configuration template builtin <template-name>",
)
@register(OS.CISCO_IOSXE, "show auto configuration template builtin")
class ShowAutoConfigurationTemplateBuiltinParser(
    BaseParser[
        ShowAutoConfigurationTemplateBuiltinResult,
        "ShowAutoConfigurationTemplateBuiltinResultWithNulls",
    ]
):
    """Parse one or more built-in interface templates."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SWITCHING})

    @classmethod
    def parse(cls, output: str) -> ShowAutoConfigurationTemplateBuiltinResult:
        """Read each named definition through its closing exit command."""
        lines = Lines(output, r"show auto configuration template builtin(?: [^\s|]+)?")
        templates: dict[str, InterfaceTemplate] = {}
        while lines.next_line:
            row = lines.expect(r"Template Name:\s*(\S+)")
            if row[1] in templates:
                raise ValueError(f"Duplicate template name: {row[0]}")
            templates[row[1]] = InterfaceTemplate(definition=_definition(lines))
        return {"templates": templates}
