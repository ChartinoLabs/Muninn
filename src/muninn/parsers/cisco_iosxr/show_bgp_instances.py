"""Parse IOS-XR `show bgp instances`."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp_instances import (
        ShowBgpInstancesResultWithNulls,
    )

InstanceName = Annotated[str, SchemaDoc("BGP instance name.")]


class BgpInstance(TypedDict):
    """Configured instance and its address families."""

    local_as: str
    vrf_count: int
    address_families: list[str]


ShowBgpInstancesResult = dict[InstanceName, BgpInstance]


@register(OS.CISCO_IOSXR, "show bgp instances")
class ShowBgpInstancesParser(
    BaseParser[ShowBgpInstancesResult, "ShowBgpInstancesResultWithNulls"]
):
    """Parse address families and VRF counts by instance name."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpInstancesResult:
        """Return address families and VRF counts by instance name."""
        instances: ShowBgpInstancesResult = {}
        current: BgpInstance | None = None
        for line in output.splitlines():
            if match := re.fullmatch(
                r"\s*\d+\s+\S+\s+(\S+)\s+([\d.]+)\s+(\d+)\s*(.*)", line
            ):
                name, local_as, count, families = match.groups()
                if name in instances:
                    raise ValueError(f"Duplicate BGP instance {name}")
                current = {
                    "local_as": local_as,
                    "vrf_count": int(count),
                    "address_families": [],
                }
                instances[name] = current
            elif current is not None and line.startswith(" "):
                families = line
            else:
                continue
            current["address_families"].extend(
                af.strip() for af in families.split(",") if af.strip()
            )
        if not instances:
            raise ValueError("No BGP instances found")
        return instances
