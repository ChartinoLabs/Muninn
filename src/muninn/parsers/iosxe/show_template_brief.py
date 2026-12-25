"""IOS-XE interface and service template binding summary."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.parsers.iosxe.show_template import TemplateName, template_row
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_template_brief import ShowTemplateBriefResultWithNulls


class InterfaceTemplate(TypedDict):
    """Binding status of an interface template."""

    source: NotRequired[str]
    bound_to_interface: NotRequired[bool | str]


class ServiceTemplate(TypedDict):
    """Binding status of a service template."""

    source: NotRequired[str]
    bound_to_session: NotRequired[bool | str]


class ShowTemplateBriefResult(TypedDict):
    """Summary of interface and service templates by name."""

    interface_templates: dict[TemplateName, InterfaceTemplate]
    service_templates: NotRequired[dict[TemplateName, ServiceTemplate]]


def _table(lines: Lines, section: str, target: str) -> dict[str, dict[str, str | bool]]:
    lines.expect(f"{section} Templates")
    lines.expect("=+")
    header = lines.expect(rf"(?i)Template-Name\s+Source\s+Bound-to-{target}")[0]
    lines.expect(r"-+\s+-+\s+-+")
    rows: dict[str, dict[str, str | bool]] = {}
    while lines.rows and lines.next_line != "Service Templates":
        name, source, bound = template_row(lines, header)
        entry: dict[str, str | bool] = {}
        if has_value(source):
            entry["source"] = source
        if has_value(bound):
            entry[f"bound_to_{target.lower()}"] = {"Yes": True, "No": False}.get(
                bound, bound
            )
        add(rows, name, entry, name)
    return rows


@register(OS.CISCO_IOSXE, "show template brief")
class ShowTemplateBriefParser(
    BaseParser[ShowTemplateBriefResult, "ShowTemplateBriefResultWithNulls"]
):
    """Parse 'show template brief'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowTemplateBriefResult:
        """Read both template tables, including an empty service table."""
        lines = Lines(command_body(output, "show template brief"))
        result: ShowTemplateBriefResult = {
            "interface_templates": cast(
                dict[str, InterfaceTemplate], _table(lines, "Interface", "Interface")
            )
        }
        if lines.rows:
            result["service_templates"] = cast(
                dict[str, ServiceTemplate], _table(lines, "Service", "Session")
            )
        lines.finish()
        return result
