"""IOS-XE template bindings on a target interface."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.parsers.iosxe.show_template import TemplateName, template_row
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_template_binding_target import (
        ShowTemplateBindingTargetResultWithNulls,
    )

ClientMac = Annotated[str, SchemaDoc("MAC address bound to the service template.")]


class InterfaceBinding(TypedDict):
    """Method and source of an interface template binding."""

    method: NotRequired[str]
    source: NotRequired[str]


class ServiceBinding(TypedDict):
    """Source of a service template binding."""

    source: NotRequired[str]


class Bindings(TypedDict):
    """Template binding tables printed for one interface."""

    interface_templates: dict[TemplateName, InterfaceBinding]
    service_templates: NotRequired[dict[TemplateName, dict[ClientMac, ServiceBinding]]]


class ShowTemplateBindingTargetResult(TypedDict):
    """Template bindings by target interface."""

    interfaces: dict[InterfaceName, Bindings]


def _bindings(lines: Lines) -> Bindings:
    header = lines.expect(r"Method\s+Source\s+Template-Name")[0]
    lines.expect(r"-+\s+-+\s+-+")
    result: Bindings = {"interface_templates": {}}
    while lines.rows and lines.next_line != "Service Templates":
        method, source, name = template_row(lines, header)
        if not has_value(name):
            raise ValueError(f"Missing template name: {method} {source} {name}")
        binding: InterfaceBinding = {}
        if has_value(method):
            binding["method"] = method
        if has_value(source):
            binding["source"] = source
        add(result["interface_templates"], name, binding, name)
    if lines.take("Service Templates"):
        lines.expect("=+")
        header = lines.expect(r"(?i)Template-Name\s+Source\s+Bound-To-Mac")[0]
        lines.expect(r"-+\s+-+\s+-+")
        result["service_templates"] = {}
        while lines.rows:
            name, source, mac = template_row(lines, header)
            if not re.fullmatch(r"[\da-fA-F]{2}(?:-[\da-fA-F]{2}){5}", mac):
                raise ValueError(f"Invalid service binding: {name} {source} {mac}")
            clients = result["service_templates"].setdefault(name, {})
            service: ServiceBinding = {}
            if has_value(source):
                service["source"] = source
            add(clients, mac, service, f"{name} {mac}")
    return result


@register(
    OS.CISCO_IOSXE,
    rf"show template interface binding target (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show template interface binding target <interface>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show template binding target (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show template binding target <interface>",
)
class ShowTemplateBindingTargetParser(
    BaseParser[
        ShowTemplateBindingTargetResult, "ShowTemplateBindingTargetResultWithNulls"
    ]
):
    """Parse 'show template [interface] binding target'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowTemplateBindingTargetResult:
        """Read the target name and its binding tables."""
        # Preserve leading blanks when Method is empty but Source is present.
        lines = Lines("")
        lines.rows.extend(cli_lines(output, aligned=True))
        lines.expect("Interface Templates")
        lines.expect("=+")
        name = lines.expect(rf"Interface:\s+({INTERFACE_NAME})")[1]
        interface = canonical_interface_name(name, os=OS.CISCO_IOSXE)
        return {"interfaces": {interface: _bindings(lines)}}
