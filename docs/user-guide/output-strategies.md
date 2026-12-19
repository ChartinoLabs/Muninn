# Output Strategies

Devices often leave lines out. An interface with IP processing disabled prints no MTU, and a subinterface prints no traffic counters. There are three ways to get a result, and they differ in how they show a field the device did not report.

!!! warning "Experiment"
    `parse_with_nulls()` and the Pydantic models are being tried out on the `experiment` branch and may change. They are not part of a release.

| | `parse()` | `parse_with_nulls()` | Pydantic model |
|---|---|---|---|
| **Unreported field** | Key is missing | `None` | `None` |
| **Returns** | `dict` | `dict` | Model object |
| **Type** | `TypedDict` | Generated `TypedDict` | Generated model |
| **Checks data against the schema** | No | No | Yes, raises `ValidationError` |
| **Parsers** | All | All; typed for the pilot parsers | Pilot parsers |

The pilot parsers are IOS `show version`, IOS-XE `show ip interface`, IOS-XR `show bgp neighbors`, Junos `show chassis hardware` and NX-OS `show track`.

## Example

`GigabitEthernet4` has IP processing disabled, so the device prints no MTU:

=== "parse()"

    ```python
    from muninn.parsers.iosxe.show_ip_interface import ShowIpInterfaceParser

    result = ShowIpInterfaceParser.parse(raw_output)
    interface = result["interfaces"]["GigabitEthernet4"]
    "mtu" in interface  # False
    interface.get("mtu")  # None
    interface["mtu"]  # KeyError
    ```

=== "parse_with_nulls()"

    ```python
    from muninn.parsers.iosxe.show_ip_interface import ShowIpInterfaceParser

    result = ShowIpInterfaceParser.parse_with_nulls(raw_output)
    interface = result["interfaces"]["GigabitEthernet4"]
    interface["mtu"]  # None, typed as int | None
    ```

=== "Pydantic model"

    ```python
    from muninn.models.iosxe.show_ip_interface import ShowIpInterfaceModel

    result = ShowIpInterfaceModel.parse(raw_output)
    result.interfaces["GigabitEthernet4"].mtu  # None, typed as int | None
    result.model_dump()  # the same dict as parse_with_nulls()
    ```

`parse_without_nulls()` does the same as `parse()`, for code that wants to be explicit.

If you don't know the parser in advance, use `Muninn().parse()` or `Muninn().parse_with_nulls()`. Both return `dict[str, Any]`.

## What Gets a Null

- **Fields** have names fixed by the schema, such as `mtu` or `counters`. These are set to `None`.
- **Entries** have names that come from the device, such as an interface, a neighbor, a prefix or an address family. These are never added, because the parser cannot know which ones you expected. An empty table looks the same in all three strategies, for example `"neighbors": {}`.

A missing nested section is `None` as a whole. A subinterface without counters has `"counters": None`, not a `counters` dict full of `None`, so check the section before reading from it:

```python
if interface["counters"] is not None:
    errors = interface["counters"]["input_errors"]
```

## Choosing One

**`parse()`**

- Smallest and fastest, and works for every parser with full types.
- The data contains only what the device reported.
- You need `.get()` or `in` for optional fields. Type checkers differ in whether they flag a missing check: pyright does, mypy and ty do not.
- Someone who only sees the data, such as JSON in a database, can't tell which other fields exist.

**`parse_with_nulls()`**

- Every field is visible in the data, so it suits JSON, tables and templates.
- Type checkers flag code that forgets the `None` case.
- Uses less memory than the Pydantic model.
- JSON gets larger, up to about twice the size when most fields are empty.

**Pydantic model**

- Attribute access, plus `model_dump()`, JSON Schema and the rest of Pydantic.
- A result that doesn't match the schema raises an error instead of passing through.
- Uses the most memory.

## Performance

The cost depends on the number of entries and on how many optional fields each one leaves empty. The first two commands leave most optional fields empty, the BGP table fills most of them, and interfaces have many fields per entry.

**IOS-XE `show ip nat translations`, 1,000,000 entries**

| Strategy | Parse | Added | Result in memory | Peak process | JSON |
|---|---|---|---|---|---|
| `parse` | 8.5 s | none | 1,420 MB | 1,769 MB | 298 MB |
| `parse_with_nulls` | 8.7 s | 4.64 s | 1,980 MB | 3,016 MB | 605 MB |
| `pydantic` | 8.4 s | 4.28 s | 2,780 MB | 3,814 MB | 605 MB |

**IOS-XE `show ip route`, 1,000,000 entries**

| Strategy | Parse | Added | Result in memory | Peak process | JSON |
|---|---|---|---|---|---|
| `parse` | 9.2 s | none | 707 MB | 989 MB | 175 MB |
| `parse_with_nulls` | 9.8 s | 3.03 s | 1,099 MB | 1,710 MB | 367 MB |
| `pydantic` | 9.8 s | 4.32 s | 2,163 MB | 2,818 MB | 367 MB |

**IOS-XE `show ip bgp`, 1,000,000 entries**

| Strategy | Parse | Added | Result in memory | Peak process | JSON |
|---|---|---|---|---|---|
| `parse` | 6.5 s | none | 779 MB | 1,103 MB | 137 MB |
| `parse_with_nulls` | 6.3 s | 2.38 s | 867 MB | 1,625 MB | 168 MB |
| `pydantic` | 6.4 s | 3.61 s | 1,843 MB | 2,626 MB | 168 MB |

**IOS-XR `show interfaces`, 10,000 entries**

| Strategy | Parse | Added | Result in memory | Peak process | JSON |
|---|---|---|---|---|---|
| `parse` | 1.3 s | none | 26 MB | 137 MB | 12 MB |
| `parse_with_nulls` | 1.4 s | 0.04 s | 37 MB | 138 MB | 18 MB |
| `pydantic` | 1.3 s | 0.11 s | 79 MB | 182 MB | 18 MB |

- **Added** is the time spent after parsing.
- **Result in memory** is the result alone.
- **Peak process** also counts the raw output and the original dict, which exists until the conversion is done.
- **JSON** is compact JSON. Both null forms have the same size.

What this shows:

- **Nulls mostly cost JSON size.** It doubles for NAT translations and routes, but grows only 1.2 times for the BGP table, where most fields are filled.
- **Pydantic mostly costs memory.** Results take 2 to 3 times as much as with `parse()`, against 1.1 to 1.6 times for `parse_with_nulls()`.
- **Both add 2 to 5 seconds per million entries**, on top of 6 to 10 seconds of parsing. At 10,000 interfaces it is about 0.1 seconds or less.

These are medians of three runs on synthetic output, using Python 3.13 on a 4-core Linux VM. Compare the rows with each other; absolute times depend on the machine. To reproduce them:

```bash
uv run python scripts/benchmark_strategies.py
```
