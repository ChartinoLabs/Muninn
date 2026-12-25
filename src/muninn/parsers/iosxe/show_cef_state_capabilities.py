"""Parse IOS-XE CEF capabilities and ISSU status."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

from ._mpls import has_value
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cef_state_capabilities import (
        ShowCefStateCapabilitiesResultWithNulls,
    )


Capability = Annotated[str, SchemaDoc("Capability label as printed by CEF.")]
Component = Annotated[str, SchemaDoc("CEF ISSU broker or component name.")]


class LabelFib(TypedDict):
    """Label FIB load sharing settings."""

    load_sharing_algorithm: str
    id: str


class ShowCefStateCapabilitiesResult(TypedDict):
    """Platform capabilities, per-family capabilities, and ISSU status."""

    supported_address_families: NotRequired[list[str]]
    active_address_families: NotRequired[list[str]]
    capabilities: dict[Capability, bool | str]
    label_fib: NotRequired[LabelFib]
    address_families: NotRequired[dict[AddressFamily, dict[Capability, bool | str]]]
    issu_status: NotRequired[dict[Component, str]]


def _flags(lines: Lines) -> dict[str, bool | str]:
    flags: dict[str, bool | str] = {}
    while row := lines.take(r"([^:]+):\s+(.+)"):
        if row[1] in flags:
            raise ValueError(f"Duplicate CEF capability: {row[0]}")
        if has_value(row[2]):
            flags[row[1]] = {"yes": True, "no": False}.get(row[2], row[2])
    if not flags:
        raise ValueError(f"Missing CEF capabilities at {lines.next_line}")
    return flags


def _issu(lines: Lines) -> dict[str, str]:
    components: dict[str, str] = {}
    while lines.rows:
        component = lines.expect(r"[^:]+")[0]
        if component in components:
            raise ValueError(f"Duplicate ISSU component: {component}")
        if not lines.next_line.endswith("."):
            raise ValueError(f"Invalid ISSU entry: {component} {lines.next_line}")
        components[component] = lines.expect(r".+\.")[0]
    return components


@register(OS.CISCO_IOSXE, "show cef state capabilities")
class ShowCefStateCapabilitiesParser(
    BaseParser[
        ShowCefStateCapabilitiesResult, "ShowCefStateCapabilitiesResultWithNulls"
    ]
):
    """Parse IOS-XE CEF capabilities and ISSU status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowCefStateCapabilitiesResult:
        """Distinguish global flags from address family flags."""
        lines = Lines(command_body(output, cls.command))
        lines.expect("CEF Capabilities:")
        supported = lines.take(r"Supported address families:\s+(.+)")
        active = lines.take(r"Active address families:\s+(.+)")
        result: ShowCefStateCapabilitiesResult = {"capabilities": _flags(lines)}
        if supported:
            result["supported_address_families"] = (
                supported[1].split() if has_value(supported[1]) else []
            )
        if active:
            result["active_address_families"] = (
                active[1].split() if has_value(active[1]) else []
            )
        if lines.take("Label-FIB CEF Status:"):
            algorithm = lines.expect(r"(.+) load sharing algorithm, id (\S+)")
            result["label_fib"] = {
                "load_sharing_algorithm": algorithm[1],
                "id": algorithm[2],
            }
        while row := lines.take(r"(\S+) CEF Capabilities:"):
            families = result.setdefault("address_families", {})
            if row[1] in families:
                raise ValueError(f"Duplicate CEF family: {row[0]}")
            families[row[1]] = _flags(lines)
        if lines.take("CEF ISSU Status:"):
            result["issu_status"] = _issu(lines)
        lines.finish()
        return result
