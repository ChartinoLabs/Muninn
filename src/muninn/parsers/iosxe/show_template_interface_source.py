"""Built-in and user-defined interface template definitions on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe.show_template import TemplateName
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_template_interface_source import (
        ShowTemplateInterfaceSourceResultWithNulls,
    )


class ShowTemplateInterfaceSourceResult(TypedDict):
    """Ordered configuration lines by interface template name."""

    templates: dict[TemplateName, list[str]]


@register(
    OS.CISCO_IOSXE,
    r"show template interface source user (?P<template>[^\s|]+)",
    doc_template="show template interface source user <template>",
)
@register(OS.CISCO_IOSXE, "show template interface source built-in Original all")
class ShowTemplateInterfaceSourceParser(
    BaseParser[
        ShowTemplateInterfaceSourceResult, "ShowTemplateInterfaceSourceResultWithNulls"
    ]
):
    """Parse 'show template interface source'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowTemplateInterfaceSourceResult:
        """Keep definition commands in order, including explicitly empty lists."""
        lines = Lines(command_body(output, "show template interface source .+"))
        user = lines.take(r"Building configuration\.\.\.")
        terminator = "!" if user else "exit"
        result: ShowTemplateInterfaceSourceResult = {"templates": {}}
        while header := lines.take(r"Template Name\s*:\s+(\S+)"):
            lines.expect(r"Template Definition\s*:")
            definition: list[str] = []
            while not lines.take(terminator):
                definition.append(lines.expect(r"(?!end$)[a-z][a-z0-9-]*(?:\s+.+)?")[0])
            add(result["templates"], header[1], definition, header[0])
        if user:
            lines.expect("end")
        if lines.rows or not result["templates"]:
            raise ValueError(f"Unexpected interface template output: {lines.next_line}")
        return result
