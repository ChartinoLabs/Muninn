"""User-defined service templates on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import PLACEHOLDER, Lines
from muninn.parsers.iosxe.show_template import TemplateName
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_template_service_source_user import (
        ShowTemplateServiceSourceUserResultWithNulls,
    )


class ServiceTemplate(TypedDict):
    """Settings of a user-defined service template."""

    description: NotRequired[str]
    vlan: NotRequired[int]
    vnid: NotRequired[str]
    inactivity_timer_seconds: NotRequired[int]
    mdns_policy: NotRequired[str]


class ShowTemplateServiceSourceUserResult(TypedDict):
    """Service templates by name."""

    templates: dict[TemplateName, ServiceTemplate]


def _settings(lines: Lines) -> ServiceTemplate:
    template: ServiceTemplate = {}
    if description := lines.value(r"Description\s*:\s+(.+)"):
        template["description"] = description
    if (vlan := lines.number(r"VLAN\s*:\s+(.+)")) is not None:
        template["vlan"] = vlan
    if vnid := lines.value(r"VNID\s*:\s+(.+)"):
        template["vnid"] = vnid
    if (
        timer := lines.take(
            rf"Inactivity-Timer\s*:\s+(?:(\d+) sec|{PLACEHOLDER}(?: sec)?)"
        )
    ) and timer[1]:
        template["inactivity_timer_seconds"] = int(timer[1])
    if policy := lines.value(r"MDNS POLICY\s*:\s+(.+?)!"):
        template["mdns_policy"] = policy
    return template


@register(
    OS.CISCO_IOSXE,
    r"show template service source user (?P<template>[^\s|]+)",
    doc_template="show template service source user <template>",
)
class ShowTemplateServiceSourceUserParser(
    BaseParser[
        ShowTemplateServiceSourceUserResult,
        "ShowTemplateServiceSourceUserResultWithNulls",
    ]
):
    """Parse 'show template service source user'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowTemplateServiceSourceUserResult:
        """Collect each template's non-placeholder settings."""
        lines = Lines(command_body(output, "show template service source user .+"))
        lines.expect(r"Building configuration\.\.\.")
        lines.expect("User Defined Service-Template")
        lines.expect("=+")
        result: ShowTemplateServiceSourceUserResult = {"templates": {}}
        while header := lines.take(r"Name\s*:\s+(\S+)"):
            add(result["templates"], header[1], _settings(lines), header[0])
        lines.expect("end")
        if lines.rows or not result["templates"]:
            raise ValueError(f"Unexpected service template output: {lines.next_line}")
        return result
