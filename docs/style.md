# Documentation Style Guide

This page defines the writing conventions for Muninn documentation. Follow these rules when creating or editing pages under `docs/` and `README.md`.

## Structural rules

### Use headings for structural divisions, not bold text

If a piece of text introduces a distinct concept, variant, or category that a reader might want to jump to, make it a heading (`###`, `####`), not bold inline text. Headings appear in the table of contents, enable deep linking, and help readers scan the page.

Avoid bold inline labels as pseudo-headings:

```markdown
**`parse()`**: omits unreported fields from the dictionary.

**`parse_with_nulls()`**: includes unreported fields with a value of `None`.
```

Use proper Markdown headings instead:

```markdown
### `parse()`

Omits unreported fields from the dictionary.

### `parse_with_nulls()`

Includes unreported fields with a value of `None`.
```

### No bare numbered headings

Do not prefix headings with bare numbers (`### 1. ...`) to indicate sequence. Headings should describe content rather than position, since page layout already conveys order.

Avoid bare numbered headings for sequences or steps:

```markdown
### 1. Import the parser
### 2. Pass the CLI output
### 3. Read the result
```

Use descriptive headings instead (and use a numbered list inside a section when explicit step order matters):

```markdown
### Import the parser
### Pass the CLI output
### Read the result
```

Explicitly named reference labels such as `## Rule 1: Results Mirror the CLI Output` are acceptable when items are cross-referenced by number elsewhere in the documentation.

### Heading hierarchy

Use heading levels to reflect the document outline, and never skip levels (for example, `##` followed directly by `####` with no `###` in between):

- `#` is reserved for the page title (one per page).
- `##` marks major sections.
- `###` marks subsections.
- `####` marks sub-subsections and should be used sparingly.

### Frame lists and avoid bold-dash list items

Introduce bulleted or numbered lists with a brief framing sentence rather than dropping a bare wall of bullets directly under a heading.

Avoid the `**Label** - explanation` list pattern (whether separated by a hyphen or an em-dash). When a list item needs a highlighted takeaway, make the bold portion a complete sentence ending in a period, followed by the unbolded explanation.

Avoid bold label fragments followed by a dash:

```markdown
- **Consistency across parsers** - Mixing keyed dictionaries with lists makes the library unpredictable.
```

Use a complete bold sentence ending in a period instead:

```markdown
- **Consistency across parsers matters.** Mixing keyed dictionaries with lists makes the library unpredictable.
```

## Tables

### Pad table cells for alignment

Markdown tables should have cell contents padded so that column borders align vertically, keeping tables readable in plain-text editors and git diffs.

Unpadded table (avoid):

```markdown
| Option | Default | Description |
|--------|---------|-------------|
| `--check` | off | Verify generated files without modifying them. |
| `--scale` | 1.0 | Scale factor for synthetic benchmark size. |
```

Padded table (preferred):

```markdown
| Option    | Default | Description                                    |
| --------- | ------- | ---------------------------------------------- |
| `--check` | off     | Verify generated files without modifying them. |
| `--scale` | 1.0     | Scale factor for synthetic benchmark size.     |
```

### Collapse large raw tables

When presenting dense benchmark or reference data, lead with a compact summary table and key takeaways, and place bulky raw tables inside an expandable `??? info "..."` admonition block.

## Punctuation and typography

### No em-dashes or double-dashes

Do not use the Unicode em-dash character (U+2014) or double hyphens (`--`) in prose. Prefer commas, parentheses, colons, or separate sentences. When a dash break is genuinely needed, use a single space-surrounded ASCII hyphen (` - `).

Avoid double hyphens or em-dashes:

```text
The parser reads the CLI output -- then constructs the dictionary.
```

Use normal punctuation or a single space-surrounded hyphen instead:

```text
The parser reads the CLI output and constructs the dictionary.
```

### No smart quotes

Use straight ASCII quotes (`"` and `'`), not curly or smart quotes. Make sure your editor does not auto-replace straight quotes in Markdown files.

### Use Oxford commas

Follow American English conventions and use the Oxford comma consistently in lists of three or more items (for example, `interfaces, VRFs, and address families`).

## Prose style

### Lead with the outcome, not the mechanism

When explaining what a feature does, state the user-visible outcome first, then explain the internal mechanism if needed.

Mechanism-first (avoid):

```text
The fill helper inspects the parser's TypedDict annotations and walks each nested dictionary to insert None for any NotRequired key not already present.
```

Outcome-first (preferred):

```text
`parse_with_nulls()` returns a dictionary where every unreported field on a reported entry is set to `None`. Internally, Muninn derives the missing keys from the parser's primary `TypedDict`.
```

### Avoid LLM writing patterns

When drafting or editing documentation with AI tools, watch for and remove these common patterns:

- **Bold-as-heading.** Covered above; if bold text introduces a topic, promote it to a real heading.
- **Clipped contrastive punchlines.** Avoid staccato pairs such as *"Dictionaries make lookups faster. They do not make parsing faster."* Write natural, complete explanations instead.
- **Formulaic rationale templates.** Avoid repeating the same `"We considered X..."` or `"The drawback is..."` framing across every section, as well as filler labels like `"What this shows:"`.
- **Redundant lead-in sentences.** Phrases such as *"Let's take a look at..."* or *"In this section, we will explore..."* add no information. Start directly with the content.
- **Over-qualification.** Phrases like *"It is important to note that"* or *"It should be noted that"* can almost always be deleted without changing meaning.
- **Trailing summaries.** Avoid restating what was just explained in an *"In summary"* paragraph at the end of a well-structured section.

### Hedge opinionated statements and stay focused

State experience-based design preferences honestly (for example, *"In our experience in network automation..."*) rather than presenting opinions as universal absolutes.

Avoid name-dropping or comparing against external libraries and tools inside general rules or guides. Keep ecosystem comparisons confined to dedicated comparison sections (such as [Design Philosophy](design.md)).

### Document intended behavior

Write documentation for the library's intended behavior and durable conventions rather than transient work-in-progress state. Avoid baking short-lived pilot parser lists, draft banners, hardcoded repository counts, or unfixed code bugs into documentation where they can quickly go stale; track implementation gaps in issues instead.

## Code examples

### Use fenced code blocks with language tags

Always specify a language tag (`python`, `bash`, `text`, `yaml`, `json`) on fenced code blocks for proper syntax highlighting.

### Separate competing examples into distinct code blocks

When comparing two approaches (such as preferred vs. avoided, or list-of-dicts vs. dict-of-dicts), place each example in its own code block with a brief sentence of prose before each explaining the difference. Do not pack competing snippets into a single code block separated only by inline comments.

### Show real inputs and outputs

Use realistic network values (real CLI commands, plausible IP addresses, real interface names) instead of placeholder names like `foo` or `bar`. Whenever illustrating how a parser behaves, name the OS and command, include the raw CLI snippet, and show the resulting structured output rather than only describing it.

Verify all code snippets, query expressions, and benchmark numbers against the codebase. When an example uses a simplified schema to focus on a concept, state that explicitly.

## Cross-references

Link to other documentation pages using relative paths, and include a brief description of what the linked page covers so readers can decide whether to follow it.

Unhelpful link text (avoid):

```markdown
See [here](conventions.md).
```

Descriptive link text (preferred):

```markdown
See [Output Conventions](conventions.md) for the rules governing parser output structure.
```

## Terminology

Use Muninn's defined vocabulary consistently across all pages:

- **Ground behavior in CLI output.** Describe what appears in or is absent from the CLI output rather than anthropomorphizing *"the device"* (for example, *"absent from the CLI output"* rather than *"the device did not report"*).
- **Use the `Output Conventions` terms strictly.** Refer to [Terms](conventions.md#terms) for the exact definitions of **Field** (scalar only), **Section** (fixed nested `TypedDict`), **Collection** (dict of entries or list of items/values), **Entry** (one dynamic item in a collection), and **Identifier** (a CLI value unique within its collection, used as its dictionary key). Reserve **key** for Python dictionary keys.
- **Use "primary schema" instead of "master schema".** Refer to the handwritten `TypedDict` in each parser module as the primary schema.
- **Use standard Python terms and plain English.** Write *"subclass of"* instead of *"is a kind of"*, and prefer concrete wording (*"people, other programs, or AI agents reading the serialized JSON"*) over vague jargon (*"downstream consumers"*).
