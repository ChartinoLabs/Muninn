# Output Conventions

This page documents the conventions that govern Muninn's parser outputs. Each rule explains what parsers produce, followed by an expandable **Why** section covering the reasoning and trade-offs behind it.

## Terms

| Term | Meaning | Examples |
|---|---|---|
| **Field** | A named attribute holding a single scalar value (`int`, `str`, `float`, `bool`). | `mtu`, `state`, `protocol` |
| **Section** | A fixed group of related fields represented as a nested `TypedDict`. | `counters`, `input_queue`, `tunnel` |
| **Collection** | A dictionary of entries or a list of items or scalar values. | `interfaces`, `neighbors`, `routes`, `helper_addresses` |
| **Entry** | One dynamic item inside a collection, derived from the CLI output. | an interface, a neighbor, a prefix, an address family |
| **Identifier** | A value from the CLI output that names an entry (unique within its collection) and is used as its dictionary key. | `GigabitEthernet1`, `10.0.0.2`, `IPv4 Unicast` |

## Rule 1: Results Mirror the CLI Output

A parsed result is a structured representation of the CLI output produced by a command. It preserves the terminology, structure, and concepts of that platform's CLI rather than forcing different operating systems into a common schema. As a result, the same networking feature may look different across IOS-XE, Junos, and EOS.

Parsers do normalize a few mechanical details: converting string values to native Python types (`"1500"` to `1500`), expanding abbreviated interface names (`Gi1` to `GigabitEthernet1`), and interpreting [placeholders](#rule-8-placeholders-are-interpreted).

Providing a vendor-agnostic, normalized data model across operating systems is **not a goal** of Muninn.

??? info "Why"

    Mirroring the CLI output makes it easy to compare a parsed result directly against the raw text and keeps each parser self-contained, with no assumptions beyond the command it parses.

    A cross-vendor normalized model would let you write one check across every operating system, but it creates two problems. First, vendors often disagree on what a state, timer, or counter means, so mapping them into shared fields risks misrepresenting platform behavior. Second, a common model pushes parsers toward a lowest common denominator: for example, `show interfaces` on IOS-XE or IOS-XR exposes detailed queuing and counter data that an equivalent command on a Juniper router or Dell switch may not include at all. Normalizing across platforms would force parsers to skip valuable platform-specific information that users on that OS still care about.

    A normalized layer can always be built on top of Muninn's output, whereas details discarded during parsing can never be recovered. Muninn focuses instead on producing a faithful structured representation of the CLI output emitted by each device.

## Rule 2: Entries Are Dictionaries, Not Lists

Key entries by their natural identifier, and nest one dictionary level per identifier rather than combining multiple identifiers into a single composite string key.

Keyed by identifier (preferred):

```python
{
    "neighbors": {
        "10.1.1.1": {"state": "FULL"},
        "10.1.1.2": {"state": "INIT"},
    }
}
```

Nested levels for multiple identifiers (preferred):

```python
{
    "GigabitEthernet0/1": {
        "groups": {
            "5": {"priority": 110},
        }
    }
}
```

Avoid lists when entries have a unique identifier, and avoid composite keys that pack multiple dimensions into one string:

```python
# Avoid: requires scanning the list to find a neighbor
{"neighbors": [{"neighbor": "10.1.1.1", "state": "FULL"}]}

# Avoid: encodes two separate identifiers in one key
{"GigabitEthernet0/1|5": {"priority": 110}}
```

Use a list only when entries have no unique identifier or when their order carries meaning:

| Data | Structure | Reason |
|---|---|---|
| Neighbors, interfaces, VLANs, prefixes | Dictionary | Each entry has a unique identifier |
| Next hops of a route | List | A connected route's next hop has no next-hop IP address |
| BGP paths to a prefix | List | Multiple paths can share the same next hop |
| Event or switchover history | List | Order matters, and events can repeat |
| Plain scalar values (such as helper addresses) | List | There are no sub-fields to key |

Never silently overwrite or drop an entry because its key already appeared in the CLI output. For example, a single switch port in `show cdp neighbors` can see multiple neighbors (such as an IP phone and a downstream switch), so keying only by local interface would overwrite earlier neighbors. When a key can repeat, add another nesting level (such as local interface, then device ID) or use a list if no combination of fields is unique.

??? info "Why"

    In our experience in network automation, most checks look up a specific known item (such as a prefix, neighbor, or VLAN) or scope work to a container like a VRF. Keyed dictionaries turn those lookups into constant-time key access instead of linear scans, and make comparing two results simpler because entry order does not matter. They optimize lookup ergonomics and lookup speed, not parse speed or memory size.

    Lists of dictionaries do have real strengths: every value carries an explicit field name, original CLI order remains guaranteed after JSON serialization across tools and languages, and they map directly to tabular exports. [Rule 3](#rule-3-entries-can-include-their-own-key) addresses the first point where helpful, and `list(result["neighbors"].values())` converts a dictionary to a list whenever you need one.

    For full Python, JMESPath, and JSONPath comparisons (and why Muninn applies this pattern consistently even to tables that are usually small), see [Dict-of-Dicts Output](design.md#dict-of-dicts-output).

## Rule 3: Entries Can Include Their Own Key

An entry may repeat its key as a field inside the entry itself. This is a judgment call per parser rather than a strict requirement, and is most useful when entries are likely to be extracted on their own or when the dictionary key is not self-explanatory.

Helpful when each entry may be queried or passed around without its surrounding keys:

```python
{
    "neighbors": {
        "GigabitEthernet1/0/1": {
            "SW2": {
                "local_interface": "GigabitEthernet1/0/1",
                "device_id": "SW2",
                "platform": "C9300",
            }
        }
    }
}
```

Usually unnecessary when the key is already obvious and unlikely to be ambiguous on its own:

```python
{
    "address_families": {
        "IPv4 Unicast": {
            "address_family": "IPv4 Unicast",
        }
    }
}
```

When an entry repeats its key, the dictionary key and the inner field value must match exactly. An entry only needs the key(s) that directly identify it (such as `local_interface` and `device_id` on a CDP neighbor above), not keys that belong to separate parent entries (for example, a neighbor nested inside a VRF does not need to repeat `vrf`).

??? info "Why"

    Entries are sometimes separated from their outer dictionary keys during querying or export. In JMESPath, for example, `neighbors.*.*[] | [?platform=='C9300']` returns matching neighbor dictionaries without their parent keys, and JMESPath provides no way to recover those keys from the path. Repeating the identifying fields inside the entry lets expressions like `[?platform=='C9300'].[local_interface, device_id]` work directly, and similarly helps with `.values()`, table exports, and templates. (JSONPath is less affected because many implementations can return the match path alongside the value.)

    Repeating a key also gives it an explicit field name: `"SW2"` alone could be a hostname or a serial number, whereas `device_id` clarifies what it represents.

    The trade-off is payload size. In synthetic benchmarks, repeating the key on every entry grew compact JSON by 18% for `show ip bgp`, 14% for `show ip route`, and 4% for IOS-XR `show interfaces`, with memory increasing by 12% or less. Because plain Python code walking the dictionaries already has the keys in hand, repeating keys is optional per parser rather than mandated across the library.

## Rule 4: Keys Are Documented in the Schema

Annotate dictionary keys in the parser's `TypedDict` with `SchemaDoc` so readers can tell what each key represents. New parsers must do this, and existing parsers are being updated over time. Other fields only need a description when the field name alone is ambiguous.

Annotated keys make nested dictionaries self-documenting (preferred):

```python
from typing import Annotated, TypedDict

from muninn.schema import SchemaDoc

LocalInterface = Annotated[str, SchemaDoc("Local interface the neighbor is seen on.")]
DeviceId = Annotated[str, SchemaDoc("Neighbor's device ID, usually its hostname.")]
PortId = Annotated[str, SchemaDoc("Neighbor's port the link connects to.")]


class ShowCdpNeighborsResult(TypedDict):
    neighbors: dict[LocalInterface, dict[DeviceId, dict[PortId, CdpNeighborEntry]]]
```

Without annotations, nested string keys give no hint about what each level represents:

```python
class ShowCdpNeighborsResult(TypedDict):
    neighbors: dict[str, dict[str, dict[str, CdpNeighborEntry]]]
```

For identifiers that mean the same in every parser, `muninn.schema` has ready-made key types such as `InterfaceName` and `VrfName`:

```python
from muninn.schema import InterfaceName


class ShowInterfacesResult(TypedDict):
    interfaces: dict[InterfaceName, InterfaceEntry]
```

??? info "Why"

    A type signature like `dict[str, dict[str, dict[str, CdpNeighborEntry]]]` gives neither a human reader nor an AI coding assistant any indication of which identifiers belong at each level. Attaching the description directly to the type lets editors, generated documentation, and generated models all surface it automatically.

    Only keys need a description, not every field, because annotating tens of thousands of self-explanatory fields (such as `mtu: int`) adds maintenance noise without adding much value.

## Rule 5: Only Reported Entries Appear

An entry appears in the result only if it is present in the CLI output. This applies even when all possible entry names come from a relatively small, known set, such as BGP address families.

When the CLI output for a neighbor only includes IPv4 Unicast (preferred):

```python
{
    "address_families": {
        "IPv4 Unicast": {"accepted_prefixes": 0},
    }
}
```

Avoid adding entries that did not appear in the CLI output:

```python
{
    "address_families": {
        "IPv4 Unicast": {"accepted_prefixes": 0},
        "VPNv4 Unicast": None,
    }
}
```

This rule applies equally to `parse()`, `parse_without_nulls()`, `parse_with_nulls()`, and the Pydantic models.

??? info "Why"

    For dynamic entries like prefixes, interfaces, or neighbors, a parser has no way of knowing which entries you expected to see.

    Even for smaller enumerable sets like BGP address families, filling in `None` for every unprinted family creates ambiguity: a `None` value could mean the family is not configured, is unsupported on that platform, or is simply unknown to the parser, and the set of valid address families changes across software versions. Keeping one consistent rule for all entries also keeps `len()` and dictionary iteration predictable without forcing callers to filter out `None` entries.

## Rule 6: Unreported Fields Are Omitted by Default

By default, `parse()` and `parse_without_nulls()` omit any field, section, or optional collection that did not appear in the CLI output. `parse_with_nulls()` and the Pydantic models include them with a value of `None`. When an entire nested section is absent from the CLI output, that section is set to `None` as a whole rather than populated as a dictionary of `None` values.

With `parse()` or `parse_without_nulls()`, absent fields and sections are omitted:

```python
{"GigabitEthernet2.10": {"mtu": 1500}}
```

With `parse_with_nulls()`, absent fields and absent sections are set to `None`:

```python
{"GigabitEthernet2.10": {"mtu": 1500, "duplex": None, "counters": None}}
```

Avoid populating an absent section with a dictionary of `None` values:

```python
{"GigabitEthernet2.10": {"mtu": 1500, "counters": {"crc": None, "runts": None}}}
```

In a parser's `TypedDict`, any field, section, or collection is marked `NotRequired` if any known CLI output omits it, and required if every known CLI output includes it. Because we gather CLI captures across different configurations and software versions but cannot anticipate every platform variation up front, a schema member initially marked required may become optional as new outputs turn up (see [Rule 12](#rule-12-schema-changes-are-announced)).

??? info "Why"

    Omitting unreported fields by default follows directly from [Rule 1](#rule-1-results-mirror-the-cli-output): the returned dictionary reflects only what appeared in the CLI output. It also produces the smallest payload and lowest memory footprint; on a million-route table, filling in `None` fields roughly doubles compact JSON size.

    The trade-off is that accessing optional fields requires `.get()`, an `in` check, or a `try`/`except KeyError` block, and people, other programs, or AI agents reading only the serialized JSON cannot see which optional fields exist without consulting the schema. That is why `parse_with_nulls()` and the generated Pydantic models are available as opt-in alternatives (see [Output Strategies](user-guide/output-strategies.md)).

    Absent sections are set to `None` as a whole rather than filled with `None` fields or an empty `{}` for two reasons: populating every optional sub-section would give every physical port a `tunnel` object full of `None` values, and typing an absent section as `SectionType | None` preserves required fields inside the section while keeping `parse_with_nulls()` identical to Pydantic's `model_dump()`.

## Rule 7: No Invented Default Values

Never substitute zero values or placeholder defaults such as `0`, `""`, `False`, or `"Unknown"` for a field that did not appear in the CLI output. Omit the field instead (so `parse_with_nulls()` and Pydantic models can populate it as `None`).

Boolean flags follow the same rule: set a flag to `True` when the CLI output reports it as enabled, set it to `False` only when the CLI output explicitly states that it is disabled, and omit it otherwise.

For example, given BGP neighbor CLI output that reports `0 accepted prefixes` with no `Maximum prefixes` or `Route-Reflector Client` line, include only the reported counter (preferred):

```python
{"accepted_prefixes": 0}
```

Avoid inventing zero or false defaults for lines absent from the CLI output:

```python
{
    "accepted_prefixes": 0,
    "max_prefixes_allowed": 0,
    "is_route_reflector_client": False,
}
```

??? info "Why"

    An invented `0` or `False` is indistinguishable from a real value reported in the CLI output. A check verifying that `max_prefixes_allowed` is configured or that `proxy_arp` is disabled would silently pass or fail based on fabricated data rather than actual output.

    For boolean flags, an absent line often does mean the feature is off, but it can also be absent because of a different software version, platform, or interface state. Leaving the field out avoids guessing; callers who want to treat an absent flag as `False` can write `entry.get("is_route_reflector_client", False)` explicitly.

## Rule 8: Placeholders Are Interpreted

When the CLI output contains a placeholder token that simply means "no value", treat the field as unreported (omit it in `parse()` and `parse_without_nulls()`, or set it to `None` in `parse_with_nulls()` and Pydantic models). When the text carries a real meaning of its own, preserve it.

| Text in CLI output | Context | Result |
|---|---|---|
| `-`, `--`, `n/a` | An empty table column | Omitted (`None` in `parse_with_nulls()` / Pydantic) |
| `never` | `Last clearing of "show interface" counters never` | Kept (counters have never been cleared) |
| `None` | A port's flow control mode on IOS-XR | Kept (one of the valid flow control modes) |
| `N/A` | Age of a static ARP entry on Arista EOS | Kept (indicates a static entry that does not age) |

A helpful guideline is to ask whether the text actually answers the question the field is asking. `"never"` answers *"when were the counters last cleared?"*, whereas a dash in a description column does not describe the interface.

??? info "Why"

    Passing raw placeholder tokens like `"-"` through unchanged would force every caller to write the same cleanup logic and would widen typed numeric fields from `int` to `int | str`.

    Conversely, stripping sentinel words globally would discard real information, since the same token can mean different things depending on context (for example, `N/A` in an empty column versus `N/A` for the age of a static ARP entry). Each parser therefore interprets placeholders in context, while the test suite flags common placeholder strings in fixtures so intentional exceptions are explicitly documented.

## Rule 9: Empty Containers Reflect Explicitly Empty Output

Return an empty dictionary (`{}`) or empty list (`[]`) when the CLI output explicitly reports a table or collection with zero items. If the CLI output contains no mention of that table or list at all, omit the collection in `parse()` and `parse_without_nulls()` (or set it to `None` in `parse_with_nulls()` and Pydantic models). `None` never means "empty".

For example, consider the output of IOS-XE `show cdp neighbors` when CDP is enabled but no neighbors are present:

```text
Device ID        Local Intrfce     Holdtme    Capability  Platform  Port ID

Total cdp entries displayed : 0
```

Because the output explicitly reports an empty neighbor table, `neighbors` is returned as an empty dictionary:

```python
{"neighbors": {}, "total_entries": 0}
```

Now compare two interfaces in IOS-XE `show ip interface`, where one explicitly prints `Helper address is not set` and the other prints no helper-address line at all:

```text
GigabitEthernet2 is up, line protocol is up
  Internet address is 10.12.0.1/30
  MTU is 1500 bytes
  Helper address is not set
  ...
GigabitEthernet4 is administratively down, line protocol is down
  Internet protocol processing disabled
```

Under this convention, `GigabitEthernet2` gets an empty list because the CLI output explicitly reported that no helper address is set, while `GigabitEthernet4` omits `helper_addresses` in `parse()` (or sets it to `None` in `parse_with_nulls()`):

```python
{
    "interfaces": {
        "GigabitEthernet2": {
            "status": "up",
            "line_protocol": "up",
            "helper_addresses": [],
            # ...
        },
        "GigabitEthernet4": {
            "status": "administratively down",
            "line_protocol": "down",
            # helper_addresses is omitted (or None with parse_with_nulls())
        },
    }
}
```

??? info "Why"

    Explicitly reporting zero items and omitting the line altogether mean different things in CLI output, so using the same representation for both would erase that distinction.

    Returning `{}` or `[]` for an empty table also works cleanly in Python: truthiness checks (`if not result["neighbors"]:`) still evaluate as expected, while `for` loops, `len()`, and unpacking all continue to work without failing on devices that happen to have zero entries.

## Rule 10: Non-Data Outputs Raise an Exception

When CLI output does not contain parseable data (as opposed to explicitly reporting zero entries), Muninn raises a specific exception rather than returning an empty dictionary or `None`:

| Scenario | Example CLI output | Result |
|---|---|---|
| Command succeeded with zero entries | `Total cdp entries displayed : 0` | Empty container ([Rule 9](#rule-9-empty-containers-reflect-explicitly-empty-output)) |
| CLI output is blank or whitespace-only | *(blank)* | `EmptyOutputError` |
| Feature is not enabled | `% BGP not active`, `% CDP is not enabled` | `FeatureNotEnabledError` |
| Device rejected the command | `% Invalid input detected` | `CommandRejectedError` |
| CLI output does not match expected format | *(unrecognized text)* | `ParseError` |
| Muninn has no parser for the OS and command | | `ParserNotFoundError` |

Commands whose primary purpose is to report a feature's operational status are an exception to this rule: for example, `show cdp` returns whether CDP is enabled as structured data rather than raising `FeatureNotEnabledError`.

`FeatureNotEnabledError` is a subclass of `EmptyOutputError`, and `CommandRejectedError` is a subclass of `ParseError`, so callers catching the broader exception automatically catch the more specific one as well. The same exceptions are raised whether you call `Muninn` or invoke a parser directly (aside from `ParserNotFoundError`, which only applies to `Muninn` auto-discovery).

??? info "Why"

    "Zero neighbors", "CDP is not enabled", and "this device rejected the command" call for different handling in automation code. If all three returned `{}`, an audit checking for unexpected CDP neighbors would silently pass on devices where CDP was never running.

    An alternative would be returning a status field on every parsed result so disabled features would not raise exceptions. However, every parser schema would need that wrapper, and any caller that forgot to check the status field would silently read an empty dictionary as valid data.

    The trade-off is that scripts running a fixed set of commands across a heterogeneous fleet need to catch `FeatureNotEnabledError` on devices that do not run that feature.

## Rule 11: The TypedDict Is the Primary Schema

By default, parsers return plain Python dictionaries that can be serialized directly to JSON. Each parser's `TypedDict` serves as its primary schema; the null-filled `TypedDict` definitions for `parse_with_nulls()` and the Pydantic models are generated from it automatically rather than maintained by hand. See [Primary Schema and Generated Types](developer-guide/writing-parsers.md#primary-schema-and-generated-types).

??? info "Why"

    Plain dictionaries require no conversion before they are stored, serialized, or passed into a template, and `TypedDict` provides static type checking with zero runtime overhead.

    Pydantic models offer attribute access and runtime validation, but they use 2 to 3 times as much memory and add roughly 45 to 55% to parse time on a million-entry table (see [Performance](user-guide/output-strategies.md#performance)). Making them opt-in gives users that convenience when they want it without imposing the overhead by default.

    Generating both derived forms from the parser's `TypedDict` keeps one source of truth to maintain, and CI verifies that generated files never drift from the primary schema.

## Rule 12: Schema Changes Are Announced

A parser's schema may change in any release as new CLI outputs are observed. Any change that can break existing callers receives a `breaking` changelog entry that explicitly names the affected operating system and command. Breaking changes include renaming or removing a field, section, or collection, changing its type or meaning, and changing a required member to optional.

Adding a new field, section, or collection, or tightening an optional one to required, is not considered breaking.

??? info "Why"

    Parser schemas evolve as more real-world CLI outputs across software versions and configurations are tested. Delaying a schema fix purely to avoid breaking changes would leave inaccurate output in circulation.

    Because Muninn ships hundreds of parsers, many releases will include a schema change for at least one command, which means the library's version number alone is not enough to tell whether your specific commands were affected. Naming the OS and command in each breaking changelog entry gives users a reliable way to check what changed for the parsers they actually use.
