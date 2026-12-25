"""Parse IOS-XE 'show license authorization' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import system_lines
from .show_license_all import Authorization, SerialNumber, parse_authorizations

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_license_authorization import (
        ShowLicenseAuthorizationResultWithNulls,
    )


class ShowLicenseAuthorizationResult(TypedDict):
    """Authorization status by serial number and purchase information."""

    authorizations: dict[SerialNumber, Authorization]
    purchased_licenses: NotRequired[str]


@register(OS.CISCO_IOSXE, "show license authorization")
class ShowLicenseAuthorizationParser(
    BaseParser[
        ShowLicenseAuthorizationResult, "ShowLicenseAuthorizationResultWithNulls"
    ]
):
    """Parse 'show license authorization' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowLicenseAuthorizationResult:
        """Read overall status and the optional purchase information section."""
        lines = system_lines(output, cls.command)
        if not lines or lines.pop(0) != "Overall status:":
            raise ValueError("Missing overall authorization status")
        split = (
            lines.index("Purchased Licenses:")
            if "Purchased Licenses:" in lines
            else len(lines)
        )
        result = ShowLicenseAuthorizationResult(
            authorizations=parse_authorizations(lines[:split], strict=True)
        )
        if split < len(lines):
            if lines[split + 1 :] != ["No Purchase Information Available"]:
                raise ValueError(
                    f"Unexpected purchase information: {lines[split + 1 :]}"
                )
            result["purchased_licenses"] = lines[split + 1]
        return result
