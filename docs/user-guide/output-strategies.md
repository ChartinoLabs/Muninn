# Output Strategies

Network device CLI output frequently omits fields that do not apply to a given entry. For example, an interface with IP processing disabled has no MTU line, and a subinterface may have no traffic counters. Muninn provides three output strategies that differ in how they represent fields absent from the CLI output and whether they return plain dictionaries or Pydantic models.

| | `parse()` / `parse_without_nulls()` | `parse_with_nulls()` | Pydantic model |
|---|---|---|---|
| **Unreported field** | Omitted from dict | Set to `None` | Set to `None` |
| **Return value** | `dict` | `dict` | Pydantic model |
| **Static typing** | Primary `TypedDict` | Generated `TypedDict` | Generated model class |
| **Runtime validation** | No | No | Yes (raises `ValidationError`) |

## Example

Consider this IOS-XE `show ip interface` CLI output for an interface with IP processing disabled, where no IP address, MTU, or proxy ARP lines appear:

```text
GigabitEthernet4 is administratively down, line protocol is down
  Internet protocol processing disabled
```

=== "parse() / parse_without_nulls()"

    ```python
    from muninn.parsers.iosxe.show_ip_interface import ShowIpInterfaceParser

    result = ShowIpInterfaceParser.parse(raw_output)
    # Equivalent explicit call: ShowIpInterfaceParser.parse_without_nulls(raw_output)
    # {
    #     "interfaces": {
    #         "GigabitEthernet4": {
    #             "status": "administratively down",
    #             "line_protocol": "down",
    #             # ip_address, mtu, proxy_arp, etc. are omitted
    #         }
    #     }
    # }

    interface = result["interfaces"]["GigabitEthernet4"]
    "mtu" in interface  # False
    interface.get("mtu")  # None
    interface["mtu"]  # KeyError
    ```

=== "parse_with_nulls()"

    ```python
    from muninn.parsers.iosxe.show_ip_interface import ShowIpInterfaceParser

    result = ShowIpInterfaceParser.parse_with_nulls(raw_output)
    # {
    #     "interfaces": {
    #         "GigabitEthernet4": {
    #             "status": "administratively down",
    #             "line_protocol": "down",
    #             "ip_address": None,
    #             "mtu": None,
    #             "proxy_arp": None,
    #             # ...remaining unreported fields set to None
    #         }
    #     }
    # }

    interface = result["interfaces"]["GigabitEthernet4"]
    interface["mtu"]  # None (typed as int | None)
    ```

=== "Pydantic model"

    ```python
    from muninn.models.iosxe.show_ip_interface import ShowIpInterfaceModel

    result = ShowIpInterfaceModel.parse(raw_output)
    # ShowIpInterfaceModel(
    #     interfaces={
    #         "GigabitEthernet4": InterfaceEntryModel(
    #             status="administratively down",
    #             line_protocol="down",
    #             ip_address=None,
    #             mtu=None,
    #             proxy_arp=None,
    #             ...
    #         )
    #     }
    # )

    result.interfaces["GigabitEthernet4"].mtu  # None (typed as int | None)
    result.model_dump()  # Plain dict matching parse_with_nulls()
    ```

If you do not know which parser to import ahead of time, you can call `Muninn().parse()`, `Muninn().parse_without_nulls()`, or `Muninn().parse_with_nulls()` (all three also work as classmethods on `Muninn` and return `dict[str, Any]`).

## What Gets Set to `None`

`parse_with_nulls()` and Pydantic models fill in `None` for any field, fixed section, or optional collection that is absent from the CLI output on a reported entry. By contrast, when the CLI output explicitly reports a collection with zero items (such as an empty CDP neighbor table or `Helper address is not set`), all three strategies return `{}` or `[]`, so truthiness checks, `for` loops, and unpacking continue to work without special cases.

| Situation in the CLI output | `parse()` / `parse_without_nulls()` | `parse_with_nulls()` / Pydantic |
|---|---|---|
| Field absent on a reported entry (e.g., `mtu`) | Key omitted | `None` |
| Fixed section absent on a reported entry (e.g., `counters` on a subinterface) | Key omitted | `None` (whole section) |
| Optional collection not mentioned in the CLI output (e.g., no `output_features` line) | Key omitted | `None` |
| Collection explicitly reported empty (e.g., zero CDP neighbors or `Helper address is not set`) | `{}` or `[]` | `{}` or `[]` |
| Individual entry not in the CLI output (e.g., another interface or address family) | Not added | Not added |

### Absent Fixed Sections

In IOS-XE `show interfaces`, a physical interface includes a block of traffic counters while its 802.1Q subinterface may not:

```text
GigabitEthernet2 is up, line protocol is up
  ...
  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,
  Encapsulation 802.1Q Virtual LAN, Vlan ID  1., loopback not set
  ...
     420298 packets input, 43681979 bytes, 0 no buffer
     0 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored
     ...
GigabitEthernet2.10 is up, line protocol is up
  ...
  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,
  Encapsulation 802.1Q Virtual LAN, Vlan ID  10.
  Last clearing of "show interface" counters never
```

With `parse()`, the `counters` key is present on `GigabitEthernet2` and omitted on `GigabitEthernet2.10`:

```python
{
    "interfaces": {
        "GigabitEthernet2": {
            "mtu": 1500,
            "vlan_id": 1,
            "counters": {
                "packets_input": 420298,
                "bytes_input": 43681979,
                "input_errors": 0,
                "crc": 0,
                # ...
            },
            # ...
        },
        "GigabitEthernet2.10": {
            "mtu": 1500,
            "vlan_id": 10,
            # counters is omitted
        },
    }
}
```

With `parse_with_nulls()`, `GigabitEthernet2.10` includes `"counters": None` as a single value rather than a dictionary filled with `None` fields:

```python
{
    "interfaces": {
        "GigabitEthernet2": {
            "mtu": 1500,
            "vlan_id": 1,
            "counters": {
                "packets_input": 420298,
                "bytes_input": 43681979,
                "input_errors": 0,
                "crc": 0,
                # ...
            },
            # ...
        },
        "GigabitEthernet2.10": {
            "mtu": 1500,
            "vlan_id": 10,
            "counters": None,
            # ...
        },
    }
}
```

Because the entire absent section is `None` (rather than `{}` or a dictionary of `None` values), type checkers enforce an existence check before you read fields inside it:

```python
if interface["counters"] is not None:
    errors = interface["counters"]["input_errors"]
```

See [Output Conventions](../conventions.md) for the full definitions of fields, sections, collections, and entries.

## Choosing a Strategy

Each strategy runs the same underlying parser, so the right choice depends on how you consume the parsed data and how large the CLI output gets.

### `parse()` / `parse_without_nulls()`

Use `parse()` (or its explicit alias `parse_without_nulls()`) when you want the leanest representation of what appeared in the CLI output, especially at high scale:

- Uses the least memory, produces the smallest serialized JSON, and runs fastest since no post-processing happens after parsing.
- Keeps the dictionary focused strictly on fields that appeared in the CLI output.
- Requires `.get()`, an `in` check, or a `try`/`except KeyError` block when reading optional fields. Static type checkers differ on missing checks: `pyright` flags direct bracket access on a `NotRequired` key, while `mypy` and `ty` do not.
- People, other programs, or AI agents reading only the serialized JSON (such as a database record, API payload, or template) cannot tell which optional fields exist without consulting the schema.

### `parse_with_nulls()`

Use `parse_with_nulls()` when you want plain dictionaries with a predictable set of keys on every entry, without paying the memory cost of Pydantic model objects:

- Every field on a reported entry is present in the dictionary, which makes the data easier to inspect for JSON exports, tabular reports, templates, and AI agents working from sample payloads.
- All major Python type checkers (`mypy`, `pyright`, and `ty`) flag code that forgets to handle `None`.
- Uses less memory than Pydantic models while producing the same serialized JSON.
- Increases JSON payload size, up to roughly double on sparse tables where most optional fields are absent (see [Performance](#performance)).

### Pydantic Models

Use the generated Pydantic models when you prefer object-style access and want runtime schema validation on top of null-filled fields:

- Provides attribute access (`result.interfaces["GigabitEthernet4"].mtu`), `model_dump()`, JSON Schema export, and the rest of the Pydantic ecosystem.
- Validates parsed output against the schema at runtime, raising a `ValidationError` if a parser returns an unexpected shape or type rather than letting it pass silently.
- Uses the most memory of the three strategies, typically 2 to 3 times as much as `parse()` (see [Performance](#performance) for measurements and the benchmark script).

## Performance

The overhead of `parse_with_nulls()` and Pydantic models depends on both the number of entries and how many optional fields are absent from the CLI output. Sparse tables (like NAT translations and routing tables) pay the largest penalty, while denser tables (like BGP) grow much less.

The table below summarizes overhead relative to `parse()` across four large synthetic CLI outputs (medians of three runs on Python 3.13, 4-core Linux VM):

| Command | Entries | Result memory (`nulls` / Pydantic) | Compact JSON (both) | Added time (`nulls` / Pydantic) |
|---|---|---|---|---|
| IOS-XE `show ip nat translations` | 1,000,000 | 1.4x / 2.0x | 2.0x | +4.6 s / +4.3 s |
| IOS-XE `show ip route` | 1,000,000 | 1.6x / 3.1x | 2.1x | +3.0 s / +4.3 s |
| IOS-XE `show ip bgp` | 1,000,000 | 1.1x / 2.4x | 1.2x | +2.4 s / +3.6 s |
| IOS-XR `show interfaces` | 10,000 | 1.4x / 3.0x | 1.5x | +0.04 s / +0.11 s |

Three practical patterns stand out from these runs:

- **Null fields primarily increase JSON size.** Compact JSON roughly doubles for sparse tables like NAT translations and IP routes, while denser outputs like BGP tables grow by only about 20%. Both `parse_with_nulls()` and Pydantic models produce identical JSON.
- **Pydantic models primarily increase memory usage.** Model objects use roughly 2 to 3 times as much memory as `parse()`, compared to 1.1 to 1.6 times for `parse_with_nulls()`.
- **Post-processing adds noticeable time only at very high scale.** Both strategies add 2 to 5 seconds per million entries on top of 6 to 10 seconds of parsing. At 10,000 interfaces, the added overhead is about 0.1 seconds or less.

??? info "Full benchmark tables"

    In the tables below, **Added** is the post-processing time after `parse()` finishes, **Result in memory** measures the returned data structure alone, **Peak process** includes the raw CLI string and intermediate dict held during conversion, and **JSON** is compact serialized JSON.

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

Compare the rows relative to one another, since absolute timings vary by hardware. You can reproduce these measurements locally with:

```bash
uv run python scripts/benchmark_strategies.py
```
