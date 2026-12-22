"""NX-OS hardware rate limits by module and class."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_hardware_rate_limiter import (
        ShowHardwareRateLimiterResultWithNulls,
    )

ModuleNumber = Annotated[str, SchemaDoc("Module number.")]
RateClass = Annotated[str, SchemaDoc("Hardware rate limiter class name.")]


class RateLimit(TypedDict):
    """Configured pps (kbps for span-egress) or disabled, and packet counts."""

    config: str
    allowed: int
    dropped: int
    total: int


class ShowHardwareRateLimiterResult(TypedDict):
    """Classes scoped to their hardware module."""

    modules: dict[ModuleNumber, dict[RateClass, RateLimit]]


@register(OS.CISCO_NXOS, "show hardware rate-limiter")
class ShowHardwareRateLimiterParser(
    BaseParser[ShowHardwareRateLimiterResult, "ShowHardwareRateLimiterResultWithNulls"]
):
    """Parse module tables, preserving spaces in class names."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.QOS})

    @classmethod
    def parse(cls, output: str) -> ShowHardwareRateLimiterResult:
        """Parse the four trailing columns independently of class name width."""
        modules: dict[str, dict[str, RateLimit]] = {}
        module = ""
        for line in output.splitlines():
            if header := re.fullmatch(r"Module:\s*(\S+)", line.strip()):
                module = header[1]
                continue
            columns = line.rsplit(None, 4)
            if (
                not module
                or len(columns) != 5
                or not all(n.isdecimal() for n in columns[-3:])
            ):
                continue
            name, config, allowed, dropped, total = columns
            classes = modules.setdefault(module, {})
            name = name.strip()
            if name in classes:
                raise ValueError(f"Duplicate class {name} on module {module}")
            classes[name] = RateLimit(
                config=config,
                allowed=int(allowed),
                dropped=int(dropped),
                total=int(total),
            )
        if not modules:
            raise ValueError("No hardware rate limits")
        return {"modules": modules}
