"""Parse IOS-XE show sdwan appqoe rm-resources output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._appqoe import banner, properties
from ._fields import add

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_appqoe_rm_resources import (
        ShowSdwanAppqoeRmResourcesResultWithNulls,
    )


class GlobalResources(TypedDict):
    """RM memory and health."""

    max_services_memory_kb: NotRequired[int]
    available_system_memory_kb: NotRequired[int]
    used_services_memory_kb: NotRequired[int]
    used_services_memory_percent: NotRequired[int]
    system_memory_status: NotRequired[str]
    num_sessions_status: NotRequired[str]
    overall_htx_health_status: NotRequired[str]


class ServiceResources(TypedDict):
    """Sessions and memory for one service."""

    max_sessions: NotRequired[int]
    used_sessions: NotRequired[int]
    memory_per_session: NotRequired[int]


ServiceName = Annotated[str, SchemaDoc("Registered service name.")]


class ShowSdwanAppqoeRmResourcesResult(TypedDict):
    """Global and registered service resources."""

    rm_global_resources: NotRequired[GlobalResources]
    registered_service_resources: NotRequired[dict[ServiceName, ServiceResources]]


@register(OS.CISCO_IOSXE, "show sdwan appqoe rm-resources")
class ShowSdwanAppqoeRmResourcesParser(
    BaseParser[
        ShowSdwanAppqoeRmResourcesResult, "ShowSdwanAppqoeRmResourcesResultWithNulls"
    ]
):
    """Parse show sdwan appqoe rm-resources."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanAppqoeRmResourcesResult:
        """Read show sdwan appqoe rm-resources output."""
        lines = banner(output, cls.command, "RM Resources")
        result = ShowSdwanAppqoeRmResourcesResult()
        if lines.take(r"RM Global Resources\s*:"):
            result["rm_global_resources"] = cast(
                GlobalResources, properties(lines, GlobalResources)
            )
        if lines.take(r"Registered Service Resources\s*:"):
            services: dict[str, ServiceResources] = {}
            while lines.rows:
                header = lines.expect(r"(\S+) Resources\s*:")
                data = cast(ServiceResources, properties(lines, ServiceResources))
                add(services, header[1], data, header[0])
            if not services:
                raise ValueError("Missing registered service resources")
            result["registered_service_resources"] = services
        lines.finish()
        if not result:
            raise ValueError("No RM resources")
        return result
