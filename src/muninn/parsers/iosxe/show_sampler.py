"""Parse IOS-XE show sampler <name> output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._command_output import command_body
from ._fields import is_placeholder

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sampler import ShowSamplerResultWithNulls

ExportId = Annotated[str, SchemaDoc("Sampler export ID.")]


class SamplerUser(TypedDict):
    """User and attachment information in the users column."""

    name: str
    traffic_type: str
    interface: str
    direction: str
    rate: str


class Sampler(TypedDict):
    """Sampling parameters and packet counters."""

    description: NotRequired[str]
    type: NotRequired[str]
    rate: NotRequired[str]
    samples: NotRequired[int]
    requests: NotRequired[int]
    users: NotRequired[SamplerUser]


class ShowSamplerResult(TypedDict):
    """Samplers by export ID."""

    samplers: dict[ExportId, Sampler]


def _sampler(line: str) -> tuple[str, Sampler]:
    # Tab stops delimit the columns even when a description contains spaces.
    cells = (
        [v.strip() for v in re.split(r"\t+", line)]
        if "\t" in line
        else re.split(r" {2,}", line.strip())
    )
    if len(cells) == 6:
        cells.append("")
    if len(cells) != 7 or not cells[0].isdecimal():
        raise ValueError(f"Invalid sampler row: {line}")
    fields: dict[str, object] = {}
    for key, value in zip(
        ("description", "type", "rate", "samples", "requests"), cells[1:6], strict=True
    ):
        if is_placeholder(value):
            continue
        if key in {"samples", "requests"}:
            if not value.isdecimal():
                raise ValueError(f"Invalid sampler counter: {line}")
            fields[key] = int(value)
        else:
            fields[key] = value
    if not is_placeholder(cells[6]):
        match = re.fullmatch(r"([^(]+)\(([^,]+),([^,]+),([^)]+)\)(\S+)", cells[6])
        if not match:
            raise ValueError(f"Invalid sampler user: {line}")
        fields["users"] = SamplerUser(
            name=match[1],
            traffic_type=match[2],
            interface=canonical_interface_name(match[3], os=OS.CISCO_IOSXE),
            direction=match[4],
            rate=match[5],
        )
    return cells[0], cast(Sampler, fields)


@register(
    OS.CISCO_IOSXE, r"show sampler (?P<name>\S+)", doc_template="show sampler <name>"
)
class ShowSamplerParser(BaseParser[ShowSamplerResult, "ShowSamplerResultWithNulls"]):
    """Parse show sampler <name>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSamplerResult:
        """Extract the reported values."""
        output = command_body(output, r"show sampler \S+")
        heading, *lines = output.strip().splitlines()
        if (
            " ".join(heading.split())
            != "Export_ID Description Type rate samples requests users"
        ):
            raise ValueError(f"Invalid sampler header: {heading}")
        samplers: dict[str, Sampler] = {}
        for line in lines:
            if not line.strip():
                continue
            key, entry = _sampler(line)
            if key in samplers:
                raise ValueError(f"Duplicate sampler: {line}")
            samplers[key] = entry
        if not samplers:
            raise ValueError("No sampler rows")
        return {"samplers": samplers}
