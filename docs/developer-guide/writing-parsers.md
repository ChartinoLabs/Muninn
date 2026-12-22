# Writing Parsers

This guide covers how to write a new parser for Muninn, following the project's conventions and design principles.

## Parser Structure

Every parser consists of:

1. A `TypedDict` defining the output schema
2. A parser class extending `BaseParser`
3. A `@register()` decorator binding it to an OS and command
4. A `tags` class variable categorizing the parser
5. A `parse()` classmethod that transforms raw CLI output into structured data

### Minimal Example

```python
"""Parser for 'show privilege' command on IOS-XE."""

import re
from typing import ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag


class ShowPrivilegeResult(TypedDict):
    """Schema for 'show privilege' parsed output."""

    privilege_level: int


@register(OS.CISCO_IOSXE, "show privilege")
class ShowPrivilegeParser(BaseParser[ShowPrivilegeResult]):
    """Parser for 'show privilege' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    _PRIVILEGE_PATTERN = re.compile(r"Current privilege level is (?P<level>\d+)")

    @classmethod
    def parse(cls, output: str) -> ShowPrivilegeResult:
        for line in output.splitlines():
            match = cls._PRIVILEGE_PATTERN.search(line.strip())
            if match:
                return ShowPrivilegeResult(
                    privilege_level=int(match.group("level")),
                )

        msg = "No privilege level found in output"
        raise ValueError(msg)
```

Callers see `ParseError` when a parser raises `ValueError`, whether they call the parser directly or go through `Muninn`. Muninn also handles blank output, rejected commands, and replies such as `% CDP is not enabled` before the parser runs, so a parser does not need to check for them.

## Key Conventions

### One Parser Per File

Each parser lives in its own file under `src/muninn/parsers/<os>/`. The filename mirrors the command with underscores replacing spaces:

- `show clock` -> `show_clock.py`
- `show ip ospf neighbor` -> `show_ip_ospf_neighbor.py`

### TypedDict Output Schemas

Parsers return plain dictionaries, but define a `TypedDict` for the return type. This provides IDE autocompletion without introducing runtime overhead.

```python
class ShowClockResult(TypedDict):
    time: str
    timezone: str
    day_of_week: str
    month: str
    day: str
    year: str
```

#### Dictionary Keys

Describe every dictionary key with `SchemaDoc`, or use a ready-made key type from `muninn.schema` when one fits:

```python
from typing import Annotated, TypedDict

from muninn.schema import SchemaDoc, VrfName

NeighborAddress = Annotated[str, SchemaDoc("IP address of the BGP neighbor.")]


class ShowIpBgpSummaryResult(TypedDict):
    vrfs: dict[VrfName, dict[NeighborAddress, BgpNeighborEntry]]
```

The test suite fails for a new parser with an undescribed key. Existing parsers that still have one are listed in `tests/undocumented_keys.json`; remove a parser from that list when you describe its keys.

#### Primary Schema and Generated Types

The `TypedDict` in the parser's module is the primary schema and single source of truth for that parser. Because `parse()` (and `parse_without_nulls()`) omits unreported keys using `NotRequired[...]`, while `parse_with_nulls()` always includes those keys as `... | None`, Python type checkers need a separate `TypedDict` to accurately type `parse_with_nulls()`. Both that null-filled `TypedDict` and the Pydantic model are generated automatically from the primary schema and committed to the repository:

| File | Contents | Edit by hand? |
|------|----------|---------------|
| `src/muninn/parsers/<os>/<command>.py` | The parser and its primary `TypedDict` (unreported fields omitted) | Yes |
| `src/muninn/nulls/<os>/<command>.py` | Generated `TypedDict` returned by `parse_with_nulls()` (unreported fields set to `None`) | No (generated) |
| `src/muninn/models/<os>/<command>.py` | Generated Pydantic model (unreported fields set to `None`) | No (generated) |

After adding or updating a parser's `TypedDict`, regenerate and commit the derived files:

```bash
uv run python scripts/generate_schemas.py
```

The `generated-schemas` CI job fails if any generated file is missing, out of date, edited by hand, or left over from a removed parser. You can run the same check locally with `--check`.

Pass the generated null `TypedDict` as the second type argument to `BaseParser` so type checkers can infer the return type of `parse_with_nulls()`:

```python
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_clock import ShowClockResultWithNulls


class ShowClockParser(BaseParser[ShowClockResult, "ShowClockResultWithNulls"]): ...
```

`parse_with_nulls()` works on every parser, even without the second type argument (in which case its return type defaults to `dict[str, Any]`).

### Tags

Built-in parsers **must** define a non-empty `tags` set using one or more values from the `ParserTag` enum. Tags categorize parsers for browsing and filtering in the parser library.

```python
tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.OSPF, ParserTag.ROUTING})
```

The full set of available tags is defined in `muninn.tags.ParserTag`. If you feel a tag is missing for your parser's feature area, you're welcome to add a new `ParserTag` value as part of your contribution.

### Output Conventions

All built-in parsers should follow the [Output Conventions](../conventions.md). The core rules that apply to every parser are:

- Key entries by their natural identifier, and use lists only when entries have no unique identifier or when order carries meaning.
- Omit fields, sections, and optional collections that do not appear in the CLI output. Never invent default values such as `0`, `""`, or `False`.
- Treat non-value placeholders (such as `-` or `n/a` in an empty column) as unreported, while keeping text that carries meaning (such as `never`).
- Preserve the values, terminology, and concepts from the CLI output rather than normalizing across operating systems.

### Multi-OS Parsers

A single parser class can be registered for multiple operating systems by stacking decorators:

```python
@register(OS.CISCO_NXOS, "show clock")
@register(OS.CISCO_IOS, "show clock")
@register(OS.CISCO_IOSXE, "show clock")
class ShowClockParser(BaseParser[ShowClockResult]): ...
```

When a parser covers multiple operating systems, place the file under the OS directory you consider the primary target. There's no need to duplicate the file across OS directories. If a different OS later needs divergent parsing logic, that's when you'd create a separate parser file under the other OS directory.

## File Placement

Each parser lives in its own file under `src/muninn/parsers/<os>/`. Parsers are auto-discovered at import time - adding a new file is all that's needed, no `__init__.py` registration required.

A typical single-OS parser:

```
src/muninn/parsers/
└── iosxe/
    ├── __init__.py
    ├── show_clock.py
    └── show_privilege.py
```

For multi-OS parsers, place the file under the primary OS directory. Only create a separate file under another OS directory if it needs different parsing logic:

```
src/muninn/parsers/
├── iosxe/
│   ├── __init__.py
│   └── show_clock.py      # registers for IOS-XE, IOS, and NX-OS
└── nxos/
    ├── __init__.py
    └── show_clock.py      # only needed if NX-OS requires different parsing logic
```

## Next Steps

- [Parser Registration](parser-registration.md) - Literal vs regex command registration
- [Testing Parsers](testing-parsers.md) - How to write test fixtures
