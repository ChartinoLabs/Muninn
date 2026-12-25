"""Shared process headings and authentication lines for NX-OS IS-IS."""

from collections.abc import Iterator
from typing import Annotated, TypedDict

from muninn.schema import SchemaDoc

from ._tables import blocks, check_new, fields, lines

Level = Annotated[str, SchemaDoc("IS-IS level.")]
LspId = Annotated[str, SchemaDoc("Link state PDU identifier.")]
TopologyId = Annotated[str, SchemaDoc("IS-IS topology ID.")]


def process_tables(
    output: str, table: str = "", *, columns: dict[str, tuple[int, ...]] | None = None
) -> Iterator[tuple[str, str, list[str]]]:
    """Yield each process and VRF with its own table, including empty VRFs."""
    header = rf"IS-IS [Pp]rocess: (\S+) {table}VRF: (\S+)"
    for match, rows in blocks(lines(output, columns), header):
        yield match[1], match[2], rows


class Authentication(TypedDict, total=False):
    """Authentication configuration and check state."""

    auth_type: str
    auth_keychain: str
    auth_check: bool
    auth_status: str


def authentication(line: str, auth: Authentication) -> bool:
    """Parse the shared per-level or per-interface auth settings."""
    if line in {"Auth check set", "No auth check"}:
        check_new(auth, "auth_check", line)
        auth["auth_check"] = line == "Auth check set"
    elif line in {"No auth type set", "No auth type and keychain"}:
        check_new(auth, "auth_status", line)
        auth["auth_status"] = line
    else:
        return fields(
            line,
            (
                r"Auth type: *(?P<auth_type>\S+)",
                r"Auth keychain: (?P<auth_keychain>\S+)",
            ),
            auth,
            set(),
        )
    return True
