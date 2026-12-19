# Output Conventions

These rules decide what a parser's result looks like. Each has a **What**, and a **Why** you can expand for the reasoning and the trade-offs.

!!! warning "Draft"
    This page is being worked out on the `experiment` branch. Existing parsers don't all follow these rules yet. See [Where the Library Stands](#where-the-library-stands).

## Terms

| Term | Meaning | Examples |
|---|---|---|
| **Field** | A name fixed by the schema. Its value can be a single value or a section. | `mtu`, `state`, `counters` |
| **Section** | A field whose value is a group of other fields. | `counters`, `input_queue` |
| **Entry** | One item among many, named by the device's output. | an interface, a neighbor, a prefix, an address family |
| **Key** | The name of an entry. | `GigabitEthernet1`, `10.0.0.2`, `IPv4 Unicast` |

## 1. Results Mirror the CLI

**What**

A result is a structured version of what the command printed, and nothing else. It uses the device's own concepts and values, so the same feature can look different on two operating systems.

Parsers do convert types (`"1500"` to `1500`), expand interface names (`Gi1` to `GigabitEthernet1`) and interpret [placeholders](#8-placeholders-are-interpreted).

A common data model across operating systems is **not a goal** of Muninn.

??? question "Why"

    You can check a result against the CLI output by eye, and a parser needs no knowledge beyond its own command.

    A common model would let you write one check for every vendor. But vendors don't agree on what a state or a counter means, so such a model either drops details or misreports them. It can be built on top of Muninn. The details could not be recovered from a Muninn that had already dropped them.

## 2. Entries Are Dictionaries, Not Lists

**What**

Key entries by what identifies them. Nest one level per identifier instead of joining them into one string.

```python
# Good
{"neighbors": {"10.1.1.1": {"state": "FULL"}, "10.1.1.2": {"state": "INIT"}}}

# Bad: finding a neighbor means searching the list
{"neighbors": [{"neighbor": "10.1.1.1", "state": "FULL"}]}

# Bad: two identifiers in one key
{"GigabitEthernet0/1|5": {"priority": 110}}
```

Use a list only if the entries have no unique key, or if their order carries meaning.

| Data | Use | Reason |
|---|---|---|
| Neighbors, interfaces, VLANs, prefixes | Dictionary | Each has a unique identifier |
| Next hops of a route | List | A connected route's next hop has no address |
| BGP paths to a prefix | List | Two paths can share a next hop |
| Event or switchover history | List | Order matters, and events can repeat |
| Plain values, such as helper addresses | List | There is nothing to key |

Never drop an entry because its key was already used. If keys can repeat, add a level or use a list.

??? question "Why"

    Most code that uses a parser asks about one known thing: is *this* neighbor up, does *this* VLAN exist. With a dictionary that is one lookup, `result["neighbors"]["10.1.1.1"]["state"]`. With a list, every such check needs a search and a decision about what to do when nothing matches. Comparing two results is also simpler, because entries don't move when their order changes.

    Dictionaries make lookups faster. They don't make parsing faster or results smaller.

    NAPALM, NTC Templates and most APIs use lists in many places, and lists have real advantages: every value has a name, order is kept, and they load straight into tables. Rule 3 can give dictionaries the first of these. For a list, use `result["neighbors"].values()`.

## 3. Entries Can Include Their Own Key

**What**

An entry may repeat its key as a field. Do this where the entry is likely to be used on its own, or where the key doesn't explain itself. It's a judgment call for each parser, not a requirement.

```python
# Helpful: each neighbor still makes sense without the keys above it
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

# Not worth it: the address family's name says it all
{"address_families": {"IPv4 Unicast": {"address_family": "IPv4 Unicast"}}}
```

When an entry does repeat its key, the two values must match. It doesn't need the keys of the entries above it: a neighbor inside a VRF can have `neighbor`, and the VRF can have `vrf`.

??? question "Why"

    An entry often gets separated from its key. JMESPath is the clearest case: `neighbors.*.*[] | [?platform=='C9300']` finds the right entries but returns them without their keys, and there is no way to ask for them. With the keys repeated, `.[local_interface, device_id]` works. The same goes for `.values()`, table exports and templates. JSONPath is less affected, because many implementations can return the path of a match.

    It also names the key. `"SW2"` could be a hostname or a serial number; `device_id` says which.

    The cost is size. Adding the key to each entry grew compact JSON by 18% for `show ip bgp`, 14% for `show ip route` and 4% for IOS-XR `show interfaces`. Memory grew by 12% or less.

    We considered requiring it everywhere. Python code that walks the dictionaries already has the keys, so for many commands it would only add size.

## 4. Keys Are Documented in the Schema

**What**

Where you can, describe what each dictionary key represents in the parser's `TypedDict`. We don't expect every parser to do this today, but new parsers and parsers that are being changed for another reason are a good place to start. Other fields only need a description when the name alone doesn't explain them.

```python
# Good
LocalInterface = Annotated[str, SchemaDoc("Local interface the neighbor is seen on.")]
DeviceId = Annotated[str, SchemaDoc("Neighbor's device ID, usually its hostname.")]


class ShowCdpNeighborsResult(TypedDict):
    neighbors: dict[LocalInterface, dict[DeviceId, CdpNeighborEntry]]


# Harder to follow, because both levels are just strings
class ShowCdpNeighborsResult(TypedDict):
    neighbors: dict[str, dict[str, CdpNeighborEntry]]
```

`SchemaDoc` is not part of the library yet.

??? question "Why"

    A type such as `dict[str, dict[str, CdpNeighborEntry]]` doesn't tell a person or a language model which identifiers to look up. Since the description is part of the type, editors, generated documentation, and generated models can all make use of it.

    This is a goal rather than a requirement because documenting every key and field in the library at once would mean writing tens of thousands of descriptions, many of which would only repeat a name like `mtu`.

## 5. Only Reported Entries Appear

**What**

An entry is in the result only if the device printed it. This also applies when all possible names are known in advance, as with address families.

```python
# Good: the neighbor has only IPv4 Unicast
{"address_families": {"IPv4 Unicast": {"accepted_prefixes": 0}}}

# Bad: a name the device never printed
{"address_families": {"IPv4 Unicast": {"accepted_prefixes": 0}, "VPNv4 Unicast": None}}
```

This is the same in `parse()`, `parse_with_nulls()` and the Pydantic models.

??? question "Why"

    For prefixes and neighbors there is no choice: the parser can't know which ones you expected.

    For address families it could list every known name. But a null there could mean that the family is not configured, not supported, or unknown to the parser, and the list would change with each software version. One rule for all entries is also easier to remember.

## 6. Unreported Fields Are Left Out

**What**

`parse()` omits a field the device didn't report. `parse_with_nulls()` and the Pydantic models include it as `None`. A missing section is `None` as a whole.

```python
# parse()
{"GigabitEthernet2.10": {"mtu": 1500}}

# parse_with_nulls()
{"GigabitEthernet2.10": {"mtu": 1500, "duplex": None, "counters": None}}

# Bad: a section full of nulls
{"GigabitEthernet2.10": {"mtu": 1500, "counters": {"crc": None, "runts": None}}}
```

A field is optional in the schema if any known output lacks it, and required if every one has it. We collect output from different configurations and versions, but can't see them all, so a required field can turn out to be optional later.

??? question "Why"

    Leaving fields out follows from rule 1: the result holds what the device said. It is also the smallest form. In a million-route table, adding the nulls doubles the JSON.

    The drawback is that someone who sees only the data can't tell which other fields exist, and has to use `.get()`. That is why `parse_with_nulls()` exists. [Output Strategies](user-guide/output-strategies.md) compares them.

    Sections are null as a whole because the alternative is misleading: every physical port would have a `tunnel` section, as if it were a tunnel.

## 7. No Made-Up Values

**What**

Never fill in `0`, `""`, `False` or `"Unknown"` for something the device didn't print. Leave the field out.

A flag is `True` if the device printed it and `False` only if the device said so. Otherwise leave it out.

```python
# Output: "0 accepted prefixes", and no "Maximum prefixes" line

# Good
{"accepted_prefixes": 0}

# Bad: there is no limit of 0, the device printed no limit
{"accepted_prefixes": 0, "max_prefixes_allowed": 0, "is_route_reflector_client": False}
```

??? question "Why"

    A made-up `0` looks exactly like a real one, so nobody can tell "no errors" from "not reported". Checks then pass or fail for the wrong reason.

    For flags, a missing line does often mean "no". We still leave that conclusion to you, because the line may be missing for another reason, such as an older software version. `entry.get("is_route_reflector_client", False)` makes the assumption visible in your code.

## 8. Placeholders Are Interpreted

**What**

If the device prints something that stands for "no value", treat the field as unreported. If the text has a meaning of its own, keep it.

| Printed | Where | Result |
|---|---|---|
| `-`, `--`, `n/a` | An empty column | Left out, `None` with nulls |
| `never` | `Last clearing of "show interface" counters never` | Kept: the counters were never cleared |
| `None` | A port's flow control mode on IOS-XR | Kept: it is one of the modes |
| `N/A` | Age of a static ARP entry on Arista EOS | Kept: static entries don't age |

When in doubt, ask whether the text answers the question the field asks. "Never" answers "when was it last cleared?", while a dash in the description column does not.

??? question "Why"

    Keeping `"-"` would push the same cleanup onto every user, and would turn a number field into a number or a string.

    Dropping every such word would lose real information. A list of words can't decide it, since the same word can be either, so each parser has to. A test flags common placeholders in test fixtures, and a parser that keeps one on purpose is listed there as an exception.

## 9. Empty Containers Were Printed Empty

**What**

Return `{}` or `[]` if the device printed the section or table with nothing in it. Leave the field out if the section wasn't printed.

```python
# "Total cdp entries displayed : 0"
{"neighbors": {}, "total_entries": 0}

# "Helper address is not set"
{"helper_addresses": []}

# No line about helper addresses at all
{}
```

`null` never means "empty".

??? question "Why"

    "The device has no neighbors" is an answer. "The device didn't say" is not. Using the same value for both would hide the difference.

    We considered `null` for an empty table, since there are no fields to show. But then `for neighbor in result["neighbors"]` fails on exactly the devices with no neighbors.

## 10. No Data Raises an Exception

**What**

| What happened | Example | Result |
|---|---|---|
| It worked, with nothing to list | `Total cdp entries displayed : 0` | Empty container (rule 9) |
| The output is blank | | `EmptyOutputError` |
| The feature is off | `% BGP not active` | `FeatureNotEnabledError` |
| The device rejected the command | `% Invalid input detected` | `CommandRejectedError` |
| The output isn't recognized | | `ParseError` |
| Muninn has no parser for it | | `ParserNotFoundError` |

A command whose purpose is to report a feature's state is different: `show cdp` returns that CDP is off as data.

`FeatureNotEnabledError` is a kind of `EmptyOutputError`, and `CommandRejectedError` is a kind of `ParseError`, so code that catches the general one also catches the specific one. Neither exists in the library yet.

??? question "Why"

    "No neighbors", "CDP is off" and "this device has no such command" need different reactions. If all three return `{}`, a check for unexpected neighbors passes on a device where CDP was never running.

    Returning a status field instead would keep exceptions out of normal use, since a feature being off is not a fault. But every result would need it, and code that forgot to check would silently read nothing.

    The drawback is that a script that runs one command across many devices has to catch the exception on those without the feature.

## 11. The TypedDict Is the Master Schema

**What**

Results are plain dictionaries that can be written as JSON. Their schema is the `TypedDict` in the parser's module. The types for `parse_with_nulls()` and the Pydantic models are generated from it and never edited by hand. See [Writing Parsers](developer-guide/writing-parsers.md#the-typeddict-is-the-master-schema).

??? question "Why"

    Dictionaries need no conversion before they are saved, sent or put in a template, and a `TypedDict` adds type checking without any cost at runtime.

    Pydantic models are more convenient to work with, but a result takes 2 to 3 times the memory, and creating it adds roughly half again to the parsing time for a million entries. So they are there when you want them, not by default.

    Generating them means there is one schema to maintain. CI checks that the generated files are up to date.

## 12. Schema Changes Are Announced

**What**

Any release before 1.0 can change a schema. A change that can break existing code gets a `breaking` changelog entry that names the operating system and command. That includes renaming or removing a field, changing its type or meaning, and making a required field optional.

Adding a field, or making an optional field required, is not breaking.

??? question "Why"

    Parsers improve as more real output turns up, and holding back a correction to keep a schema stable would keep wrong data in use.

    With hundreds of parsers, most releases will break something for someone, so the version number says little about the commands you use. The changelog entry has to carry that information.

## Where the Library Stands

| Rule | Today |
|---|---|
| 2. Dictionaries | 44 of about 980 parser files use lists of dictionaries. Not reviewed yet. |
| 4. Documented keys | Not started. `SchemaDoc` is proposed in [#665](https://github.com/ChartinoLabs/Muninn/pull/665). |
| 7. Made-up values | 95 parser files are listed in `tests/parsers/made_up_defaults.json`. New ones fail a test. |
| 8. Placeholders | A test covers `-`, `---`, `NA`, `N/A`, `none` and empty strings in fixtures. |
| 9. Empty containers | Not checked. IOS-XE `show ip interface` always has `input_features`, but `output_features` is optional. |
| 10. No data | Inconsistent. `% CDP is not enabled` returns no neighbors, `% BGP not active` raises `EmptyOutputError`, and some empty tables raise it too. A parser called directly raises `ValueError`. |
