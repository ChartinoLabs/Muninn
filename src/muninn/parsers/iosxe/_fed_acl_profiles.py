"""Read the shared headings in FED ACL key and parallel key profiles."""

import re
from collections.abc import Callable, Iterator
from typing import Annotated, TypeVar

from muninn.schema import SchemaDoc

from ._fields import add, cli_lines
from ._security import Lines

_Format = TypeVar("_Format")
ProfileName = Annotated[str, SchemaDoc("ACL key profile name.")]
PacketFormat = Annotated[str, SchemaDoc("Packet format.")]


def profile_lines(output: str, *, parallel: bool) -> tuple[Lines, str]:
    """Read the profile table title and direction."""
    lines = Lines.from_rows(cli_lines(output))
    lines.expect("-+")
    lines.expect("Parallel Key Profile Info" if parallel else "Key Profile Info")
    lines.expect("-+")
    direction = lines.expect(r"<< (\S+) >>")[1]
    if not lines.rows:
        raise ValueError("Missing ACL key profiles")
    return lines, direction


def profile_rows(
    lines: Lines,
    direction: str,
    read_format: Callable[[Lines], _Format],
    *,
    parallel: bool,
) -> Iterator[tuple[re.Match[str], dict[str, _Format]]]:
    """Read named profiles and any packet formats following their indexes."""
    # The parallel profile heading is spelled "Paralley" in the CLI.
    kind = "Paralley Key Profile" if parallel else "Key Profile"
    while lines.rows:
        row = lines.expect(rf"\[{re.escape(direction)} {kind}: (\S+), Idx: (\d+)\]")
        formats: dict[str, _Format] = {}
        while lines.rows and not lines.next_line.startswith("["):
            name = lines.expect(r"\S+")[0]
            if not lines.next_line.startswith("OID:"):
                raise ValueError(f"Expected OIDs after {name}: {lines.next_line}")
            add(formats, name, read_format(lines), name)
        yield row, formats
