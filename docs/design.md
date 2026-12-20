# Design Philosophy

Muninn's design is informed by lessons learned from existing parser ecosystems in the network automation space, particularly Cisco's [Genie parsers](https://github.com/CiscoTestAutomation/genieparser) and TextFSM-based template repositories like [ntc-templates](https://github.com/networktocode/ntc-templates). Both are valuable tools that have served the community well, but each carries trade-offs that Muninn aims to address.

## Guiding Principle

Muninn is a standalone CLI output parser library. It transforms unstructured text output from network devices into structured Python data structures. Nothing more, nothing less.

Muninn also aims to offer a superior developer experience through modern Python type hinting practices. Every parser defines a `TypedDict` that describes the structure of its output, enabling faster and more confident development - especially for users leveraging AI coding assistants that can reason about typed data structures.

By design, Muninn does not normalize output into a common data model across different operating systems. Each parser's output reflects the structure and concepts of the CLI command that produced it. For the specific rules parsers follow and the reasoning behind them, see [Output Conventions](conventions.md).

## Comparison with Existing Approaches

### Cisco Genie Parsers

Genie parsers are arguably the most flexible and customizable community-driven parser system in the network automation ecosystem. They support a wide range of platforms, handle complex and deeply hierarchical output well, and have years of production use behind them.

However, Genie parsers are tightly coupled to the PyATS/Genie framework. You cannot use Genie parsers by themselves without installing PyATS, creating mock device objects, and navigating framework abstractions. This limits adoption for users who simply want to parse CLI output in a standalone script or application.

Other areas where Muninn takes a different path:

| Aspect | Genie | Muninn |
|--------|-------|--------|
| **Dependencies** | Requires PyATS framework and device objects | Zero framework dependencies |
| **Type system** | Custom schema engine (`Schema`, `Any()`, `Optional()`) | Native Python `TypedDict` |
| **IDE support** | None - custom schema provides no autocompletion | Full autocompletion via `TypedDict` return types |
| **Test metadata** | Golden files with no platform/version provenance | Every test case tracks platform and software version |

Muninn acknowledges that Genie got the output format right. The dict-of-dicts pattern, where parsed data is keyed by meaningful identifiers like neighbor IDs or interface names, is clean and predictable. Muninn adopts this pattern directly.

### TextFSM / ntc-templates

ntc-templates is a community-maintained repository of TextFSM templates for parsing network device output. It has broad device coverage, integrates seamlessly with Netmiko (`use_textfsm=True`), and is accessible to network engineers who may not be comfortable writing Python parsing logic.

TextFSM's template language works well for flat, tabular output. However, it has fundamental limitations when dealing with the kind of data network parsers frequently encounter:

| Aspect | ntc-templates / TextFSM | Muninn |
|--------|------------------------|--------|
| **Output structure** | Always returns a list of flat dicts - no nesting is possible | Returns keyed, nested dicts that mirror the data's natural hierarchy |
| **Type information** | Scalar values are always strings; some fields use TextFSM's `List` type to return a list of strings | `TypedDict` schemas with proper Python types (`int`, `str`, `bool`) |
| **Hierarchical data** | Not supported - the template language can only produce flat records | Native Python logic handles arbitrary nesting |
| **IDE / AI support** | No type hints on results | Full autocompletion and type checking via `TypedDict` |
| **Debugging** | Requires tracing state machine logic across a separate template file | Standard Python debugging in a single `.py` file |
| **Template language** | Domain-specific (TextFSM syntax) | Standard Python - no new language to learn |

TextFSM is a great fit when you need quick parsing of simple, tabular commands across many device types. Where it struggles is complex output with multiple levels of nesting, conditional sections, or values that need type conversion. These are exactly the cases where a Python-native parser has the most room to express the output cleanly.

## Design Decisions

### Standalone by Default

Muninn has no knowledge of or dependency on any connection library or automation framework. The interface is deliberately minimal:

```python
import muninn

mn = muninn.Muninn()
result = mn.parse("nxos", "show ip ospf neighbor", raw_output)
```

No device objects. No connection handling. No framework concepts. Just an OS identifier, a command, and raw text in - structured data out. A user should be able to `pip install muninn-parsers` and use it in any Python project.

### One Parser Per File

Each parser lives in its own file. This keeps individual files focused, makes it easy to find the parser for a given command, and simplifies testing. Shared parsing utilities for common output patterns (e.g., interface name normalization) are encouraged, but bundling entire feature sets into a single file is not.

### Native Python Typing

Parsers return plain `dict` objects that are JSON-serializable with no special types. Each parser also defines a `TypedDict` that describes the structure of its return value. This gives users a choice:

- Use `Muninn().parse()` for a quick `dict[str, Any]` result with no extra imports
- Import the parser directly to get `TypedDict`-annotated results with full IDE autocompletion and type checking

Each parser's `TypedDict` serves as the single source of truth for its schema. Alternative output forms, including null-filled `TypedDict` definitions for `parse_with_nulls()` and generated Pydantic models, are derived from it automatically rather than maintained by hand. See [Output Strategies](user-guide/output-strategies.md) for details.

The `TypedDict` approach also benefits AI-assisted coding - language models can reason about the structure of parsed data when type information is available.

### Dict-of-Dicts Output

Parsed output is keyed by natural identifiers (such as prefixes, interface names, neighbor IDs, or VRF names) rather than returned as lists of dictionaries. In our experience in network automation, most checks verify a known item against expected state or scope work to a specific container like a VRF. Keying entries directly makes that code shorter, easier to follow, and faster at scale.

#### Example 1: Single Routing Table

The two examples below use simplified routing-table shapes to keep the focus on traversal patterns. Compare looking up the protocol for a specific prefix (`10.2.2.0/24`) in a hypothetical list-of-dicts structure versus Muninn's dict-of-dicts pattern.

With a hypothetical **list-of-dicts** structure:

```python
data = {
    "routes": [
        {"prefix": "10.1.1.0/24", "protocol": "connected", "metric": 0},
        {"prefix": "10.2.2.0/24", "protocol": "ospf", "metric": 20},
    ]
}
```

With Muninn's **dict-of-dicts** pattern:

```python
data = {
    "routes": {
        "10.1.1.0/24": {"protocol": "connected", "metric": 0},
        "10.2.2.0/24": {"protocol": "ospf", "metric": 20},
    }
}
```

=== "Python"

    With a list of dicts, finding a specific prefix requires scanning through the list linearly (O(n)) until you find a match:

    ```python
    protocol = None
    for route in data["routes"]:
        if route["prefix"] == "10.2.2.0/24":
            protocol = route["protocol"]
            break
    ```

    You can compress that into a `next()` call with a generator expression, though it is harder to read and still performs the same O(n) linear scan under the hood:

    ```python
    protocol = next(
        (r["protocol"] for r in data["routes"] if r["prefix"] == "10.2.2.0/24"),
        None,
    )
    ```

    With Muninn's dict of dicts, the same lookup is both simpler to read and a constant-time (O(1)) hash lookup:

    ```python
    protocol = data["routes"].get("10.2.2.0/24", {}).get("protocol")
    ```

=== "JMESPath"

    With a list of dicts, JMESPath has to filter every element in the list and then unwrap the single-item list it returns:

    ```text
    routes[?prefix=='10.2.2.0/24'].protocol | [0]
    ```

    With a dict of dicts, you navigate straight to the prefix key and get the value directly:

    ```text
    routes."10.2.2.0/24".protocol
    ```

=== "JSONPath"

    With a list of dicts, JSONPath requires a filter expression that checks `prefix` on every route entry:

    ```text
    $.routes[?@.prefix=='10.2.2.0/24'].protocol
    ```

    With a dict of dicts, you index directly by the prefix key with no filter expression needed:

    ```text
    $.routes['10.2.2.0/24'].protocol
    ```

#### Example 2: VRF-Scoped Routing Tables

The difference compounds when CLI output is hierarchical. A common list-of-dicts pattern represents each VRF as a dictionary containing a `name` and a `prefixes` list of dictionaries. Nesting dictionaries instead lets you jump straight to one VRF for both targeted lookups and scoped iteration.

With a hypothetical **nested list-of-dicts** structure:

```python
data = {
    "vrfs": [
        {
            "name": "default",
            "prefixes": [
                {"prefix": "10.1.1.0/24", "protocol": "connected", "metric": 0},
            ],
        },
        {
            "name": "CORP",
            "prefixes": [
                {"prefix": "10.2.2.0/24", "protocol": "ospf", "metric": 20},
                {"prefix": "10.3.3.0/24", "protocol": "bgp", "metric": 100},
            ],
        },
    ]
}
```

With Muninn's **nested dict-of-dicts** pattern:

```python
data = {
    "vrfs": {
        "default": {
            "prefixes": {
                "10.1.1.0/24": {"protocol": "connected", "metric": 0},
            }
        },
        "CORP": {
            "prefixes": {
                "10.2.2.0/24": {"protocol": "ospf", "metric": 20},
                "10.3.3.0/24": {"protocol": "bgp", "metric": 100},
            }
        },
    }
}
```

=== "Python"

    With nested lists of dicts, looking up a prefix inside a specific VRF requires scanning for the VRF first and then scanning its `prefixes` list. Even iterating over one VRF requires searching `vrfs` first:

    ```python
    protocol = None
    for vrf in data["vrfs"]:
        if vrf["name"] == "CORP":
            for entry in vrf["prefixes"]:
                if entry["prefix"] == "10.2.2.0/24":
                    protocol = entry["protocol"]
                    break
            break

    corp_prefixes = next(
        (vrf["prefixes"] for vrf in data["vrfs"] if vrf["name"] == "CORP"),
        [],
    )
    for entry in corp_prefixes:
        ...
    ```

    With nested dicts, you jump directly to the `CORP` VRF in constant time, then look up a single prefix directly or iterate straight over that VRF's prefixes:

    ```python
    corp_prefixes = data["vrfs"].get("CORP", {}).get("prefixes", {})
    protocol = corp_prefixes.get("10.2.2.0/24", {}).get("protocol")

    for prefix, entry in corp_prefixes.items():
        ...
    ```

=== "JMESPath"

    With nested lists of dicts, you have to filter `vrfs`, flatten its `prefixes` list, filter again for the prefix, and unwrap the result:

    ```text
    vrfs[?name=='CORP'].prefixes[] | [?prefix=='10.2.2.0/24'].protocol | [0]
    vrfs[?name=='CORP'].prefixes[]
    ```

    With nested dicts, you follow the VRF and prefix keys directly with no filter expressions or flattening:

    ```text
    vrfs.CORP.prefixes."10.2.2.0/24".protocol
    vrfs.CORP.prefixes
    ```

=== "JSONPath"

    With nested lists of dicts, both targeted lookups and VRF-scoped queries require chained filter expressions across each list level:

    ```text
    $.vrfs[?@.name=='CORP'].prefixes[?@.prefix=='10.2.2.0/24'].protocol
    $.vrfs[?@.name=='CORP'].prefixes[*]
    ```

    With nested dicts, you traverse directly into the `CORP` VRF key and select either one prefix or all prefixes under it:

    ```text
    $.vrfs['CORP'].prefixes['10.2.2.0/24'].protocol
    $.vrfs['CORP'].prefixes.*
    ```

With lists of dictionaries, every level of lookup scans linearly, or forces you to write boilerplate to re-index those lists into dictionaries yourself before doing any real work. On a full routing or BGP table with hundreds of thousands of prefixes across multiple VRFs, constant-time lookups avoid repeated scans while keeping traversal code readable.

#### Why Use Dictionaries Everywhere, Not Just for Large Tables?

It is reasonable to ask why Muninn does not use keyed dictionaries only for commands that obviously grow large (like routing or BGP tables) and lists of dictionaries everywhere else. There are two reasons:

1. **We do not want to assume what will or will not scale.** A table that stays small in most networks can still grow large in specific environments. Most devices only see a handful of CDP neighbors, for example, but a hub in a large Layer 2 Metro Ethernet WAN could see hundreds or thousands. Standardizing on keyed dictionaries avoids guessing which commands will ever need constant-time lookups.
2. **Consistency across parsers matters.** Mixing keyed dictionaries in some parsers with lists of dictionaries in others makes the library unpredictable as you move from one command to the next. Standardizing on one default pattern gives users a consistent way to navigate parsed data while scaling to whichever commands grow large in their environment.

Lists are still used where entries have no unique identifier or where order carries meaning. See [Output Conventions](conventions.md#rule-2-entries-are-dictionaries-not-lists) for examples and trade-offs.

### Test Metadata

Every test case includes metadata tracking the hardware platform and software version the test data came from. This serves three purposes:

1. **User confidence** - users can see whether their platform/version combination is tested
2. **Coverage tracking** - maintainers can identify gaps
3. **Regression context** - when a parser breaks, metadata helps determine if it's version-specific
