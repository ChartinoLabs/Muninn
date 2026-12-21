# Quick Start

This guide walks through the basics of using Muninn to parse network device CLI output.

## Basic Usage

The core workflow is simple: create a `Muninn` instance and call `parse()` with three arguments:

1. **OS identifier** - which network operating system produced the output
2. **Command** - the CLI command that was run
3. **Output** - the raw text output from the device

```python
from typing import Any

import muninn

mn: muninn.Muninn = muninn.Muninn()

raw_output: str = """
*04:45:00.857 UTC Thu Aug 7 2025
"""

result: dict[str, Any] = mn.parse("iosxe", "show clock", raw_output)
print(result)
# {'time': '04:45:00.857', 'timezone': 'UTC', 'day_of_week': 'Thu',
#  'month': 'Aug', 'day': '7', 'year': '2025'}
```

## OS Identifiers

Muninn accepts flexible OS identifiers. These all resolve to the same platform:

```python
mn.parse("nxos", "show clock", output)
mn.parse("cisco_nxos", "show clock", output)
mn.parse("nexus", "show clock", output)
mn.parse("nx-os", "show clock", output)
```

You can also use the `OS` enum directly:

```python
from muninn import OS

mn.parse(OS.CISCO_NXOS, "show clock", output)
```

## Class-Level Parsing

For one-off parsing without managing an instance:

```python
from typing import Any

import muninn

result: dict[str, Any] = muninn.Muninn.parse("iosxe", "show clock", raw_output)
```

## Using a Parser Directly

When you already know which OS and command you are parsing, the preferred approach is to import the parser class and its `TypedDict` directly. This gives you static type checking and IDE autocompletion on the parsed result:

```python
from muninn.parsers.iosxe.show_clock import ShowClockParser, ShowClockResult

raw_output: str = """
*04:45:00.857 UTC Thu Aug 7 2025
"""

result: ShowClockResult = ShowClockParser.parse(raw_output)
print(result["timezone"])
# UTC
```

A direct call follows the same [local parser](../user-guide/local-parsers.md) overrides and fallback as `Muninn`.

## Handling Unreported Fields

By default, `parse()` omits any field absent from the CLI output. You can call `parse_without_nulls()` to make that behavior explicit, or `parse_with_nulls()` to include unreported fields as `None`. Importing the parser directly gives you typed results for both:

```python
from muninn.nulls.iosxe.show_ip_interface import ShowIpInterfaceResultWithNulls
from muninn.parsers.iosxe.show_ip_interface import (
    ShowIpInterfaceParser,
    ShowIpInterfaceResult,
)

raw_output: str = """
GigabitEthernet4 is administratively down, line protocol is down
  Internet protocol processing disabled
"""

# Omits unreported fields (same as ShowIpInterfaceParser.parse(...))
without_nulls: ShowIpInterfaceResult = ShowIpInterfaceParser.parse_without_nulls(
    raw_output
)

# Includes unreported fields as None
with_nulls: ShowIpInterfaceResultWithNulls = ShowIpInterfaceParser.parse_with_nulls(
    raw_output
)
```

Both `parse_without_nulls()` and `parse_with_nulls()` are also available on `Muninn()` (and as classmethods on `Muninn`) when you do not know the parser ahead of time, returning `dict[str, Any]`. For generated Pydantic models, full output snippets, and performance comparisons, see [Output Strategies](../user-guide/output-strategies.md).

## Handling Errors

Muninn raises specific exceptions for different failure modes:

```python
from typing import Any

from muninn import (
    CommandRejectedError,
    EmptyOutputError,
    FeatureNotEnabledError,
    Muninn,
    ParseError,
    ParserNotFoundError,
)

mn: Muninn = Muninn()

try:
    result: dict[str, Any] = mn.parse("iosxe", "show cdp neighbors", raw_output)
except FeatureNotEnabledError:
    print("CDP is not enabled")
except EmptyOutputError:
    print("The CLI output is empty")
except CommandRejectedError:
    print("The device rejected the command")
except ParserNotFoundError:
    print("No parser available for this OS/command combination")
except ParseError:
    print("Parser failed to extract structured data")
```

`FeatureNotEnabledError` is a subclass of `EmptyOutputError`, and `CommandRejectedError` is a subclass of `ParseError`, so list them first or catch only the broader exception. See [Rule 10](../conventions.md#rule-10-non-data-outputs-raise-an-exception) for when each one is raised.

## Listing Available Parsers

To see what parsers are registered:

```python
from muninn import Muninn, OS

mn: Muninn = Muninn()

os_entry: OS
command: str
for os_entry, command in mn.registry.list_parsers():
    print(f"{os_entry.value.name}: {command}")
```

For richer metadata including tags:

```python
from muninn import Muninn
from muninn.registry import ParserInfo

mn: Muninn = Muninn()

info: ParserInfo
for info in mn.registry.list_parser_catalog():
    tags: str = ", ".join(sorted(info.tags))
    print(f"{info.os.value.name}: {info.command_template} [{tags}]")
```

## Next Steps

- [Output Strategies](../user-guide/output-strategies.md) - Compare omitted fields, `parse_with_nulls()`, and Pydantic models
- [Output Conventions](../conventions.md) - Rules that govern parser output structure
- [Configuration](../user-guide/configuration.md) - Customize execution mode and parser paths
- [Local Parsers](../user-guide/local-parsers.md) - Load your own parser modules
- [Parser Library](../library.md) - Browse all available parsers
