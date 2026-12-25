"""Parse IOS-XE show parameter-map type inspect-global output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._inspect import NUMBER, is_missing
from muninn.parsers.iosxe._inspect_parameters import (
    COMMON,
    LIMITS,
    VALUE,
    InspectionSettings,
    SessionLimits,
    settings_block,
)
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_parameter_map_type_inspect_global import (
        ShowParameterMapTypeInspectGlobalResultWithNulls,
    )


class ShowParameterMapTypeInspectGlobalResult(InspectionSettings, SessionLimits):
    """Global inspection settings and VRF parameter map assignments."""

    log_flow: NotRequired[bool]
    log_flow_export_fnf: NotRequired[bool]
    log_flow_export_template_timeout_rate: NotRequired[int]
    session_reclassify: NotRequired[str]
    vpn_zone_security: NotRequired[str]
    vpn_disallow: NotRequired[str]
    vrfs: NotRequired[dict[VrfName, str]]


_SETTINGS = (
    *COMMON,
    *LIMITS,
    r"(?P<log_flow>no) log flow",
    r"(?P<log_flow_export_fnf>no) log flow-export fnf",
    r"log flow-export template timeout-rate "
    rf"(?P<log_flow_export_template_timeout_rate>{NUMBER})",
    rf"Session reclassify (?P<session_reclassify>{VALUE})",
    rf"vpn zone security (?P<vpn_zone_security>{VALUE})",
    rf"vpn disallow (?P<vpn_disallow>{VALUE})",
)


@register(OS.CISCO_IOSXE, "show parameter-map type inspect-global")
class ShowParameterMapTypeInspectGlobalParser(
    BaseParser[
        ShowParameterMapTypeInspectGlobalResult,
        "ShowParameterMapTypeInspectGlobalResultWithNulls",
    ]
):
    """Parse show parameter-map type inspect-global."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowParameterMapTypeInspectGlobalResult:
        """Read the CLI output."""
        lines = Lines(command_body(output, "show parameter-map type inspect-global"))
        lines.expect("parameter-map type inspect-global")
        settings = settings_block(
            lines, _SETTINGS, ShowParameterMapTypeInspectGlobalResult
        )
        for name in ("log_flow", "log_flow_export_fnf"):
            if name in settings:
                settings[name] = False
        seen: set[str] = set()
        while row := lines.take(rf"vrf (\S+) inspect ({VALUE})"):
            if row[1] in seen:
                raise ValueError(f"Duplicate VRF: {row[0]}")
            seen.add(row[1])
            if not is_missing(row[2]):
                settings.setdefault("vrfs", {})[row[1]] = row[2]
        lines.finish()
        if not settings:
            raise ValueError("Missing global inspection settings")
        return cast(ShowParameterMapTypeInspectGlobalResult, settings)
