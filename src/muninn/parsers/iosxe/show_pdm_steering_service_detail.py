"""Parse IOS-XE show pdm steering service detail output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines
from ._pdm_steering import ServiceDetail, ServiceName, service_details

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_pdm_steering_service_detail import (
        ShowPdmSteeringServiceDetailResultWithNulls,
    )


class ShowPdmSteeringServiceDetailResult(TypedDict):
    """Steering services with firewall and locator information."""

    services: dict[ServiceName, ServiceDetail]


@register(
    OS.CISCO_IOSXE,
    r"show pdm steering service (?P<service>\S+) detail",
    doc_template="show pdm steering service <service> detail",
)
class ShowPdmSteeringServiceDetailParser(
    BaseParser[
        ShowPdmSteeringServiceDetailResult,
        "ShowPdmSteeringServiceDetailResultWithNulls",
    ]
):
    """Parse show pdm steering service detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPdmSteeringServiceDetailResult:
        """Read the CLI output."""
        return {"services": service_details(cli_lines(output))}
