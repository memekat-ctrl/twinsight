"""A small FortiOS configuration-text parser that keeps line numbers.

It understands the CLI export shape only: `config <path>` … `end`, `edit <name>` … `next`, `set <key>
<values…>`, `unset <key>`, `append <key> <values…>` and `unselect <key> <values…>`. Nesting is tracked
with a stack, so it also reads VDOM-mode exports (`config global` / `config vdom` → `edit <vdom>` →
sections) and nested tables inside an edit block (for example `config ipv6` inside an interface).

Nothing is interpreted here: the checks decide what a value means. Every line the parser cannot place is
recorded as a problem, attached to the section it occurred in; problems that break the nesting itself
(a stray `end`/`next`, a `set` outside any section, a section or edit never closed) are STRUCTURAL and make
the whole text unreliable, because everything after them may be attributed to the wrong section.
"""
from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field

CONFIG_VERSION = re.compile(
    r"^#config-version=(?P<model>[A-Za-z0-9_]+)-(?P<version>\d+\.\d+\.\d+)-FW-build(?P<build>\d+)(?P<rest>\S*)",
    re.M)
STRUCTURAL = {"end without config", "next without edit", "set outside any section", "edit outside a config section",
              "section not closed", "edit not closed"}


@dataclass
class Setting:
    key: str
    values: list[str]
    line: int                   # 1-based line of the LAST statement that touched this key
    unset: bool = False         # `unset <key>`: explicitly cleared
    lines: list[int] = field(default_factory=list)   # every statement that contributed (set/append/unselect)
    partial: bool = False       # `append`/`unselect` without an earlier `set`: the base value is not in the text

    def __post_init__(self) -> None:
        if not self.lines:
            self.lines = [self.line]


@dataclass
class Block:
    """One `edit <name>` block (or the body of a section without edits when name is None)."""
    name: str | None
    line: int
    end_line: int | None = None
    settings: dict[str, Setting] = field(default_factory=dict)   # last statement wins, like the CLI
    repeated: dict[str, list[int]] = field(default_factory=dict)  # every line a key was `set` on, when > 1
    children: list["Section"] = field(default_factory=list)


@dataclass
class Section:
    path: str                   # "system global", "firewall policy", …
    scope: str | None           # None = outside any wrapper; "global" under `config global`; a VDOM name under `config vdom`
    line: int
    end_line: int | None = None
    body: Block | None = None   # settings written directly in the section (no edits)
    edits: dict[str, Block] = field(default_factory=dict)
    edit_order: list[str] = field(default_factory=list)
    problems: list[dict] = field(default_factory=list)   # problems recorded while this section was open

    @property
    def reliable(self) -> bool:
        return not self.problems


@dataclass
class Config:
    sections: list[Section] = field(default_factory=list)
    problems: list[dict] = field(default_factory=list)   # {"line", "text", "problem", "section", "structural"}
    header: dict | None = None  # parsed #config-version line, if any
    line_count: int = 0

    @property
    def structural_problems(self) -> list[dict]:
        return [p for p in self.problems if p["structural"]]

    def find(self, path: str, scope: str | None = None, any_scope: bool = False) -> list[Section]:
        """Sections with this path. By default the scope must match exactly (None = plain export);
        any_scope=True returns them from every scope, in file order."""
        return [s for s in self.sections if s.path == path and (any_scope or s.scope == scope)]

    def scopes(self) -> list[str | None]:
        seen: list[str | None] = []
        for s in self.sections:
            if s.scope not in seen:
                seen.append(s.scope)
        return seen


def _split(line: str) -> list[str]:
    try:
        return shlex.split(line, posix=True)
    except ValueError:
        return line.split()


def parse_header(text: str) -> dict | None:
    match = CONFIG_VERSION.search(text)
    if not match:
        return None
    line = text.count("\n", 0, match.start()) + 1
    return {"model": match["model"], "version": match["version"], "build": match["build"], "line": line,
            "text": match.group(0)}


def parse(text: str) -> Config:
    config = Config(header=parse_header(text))
    lines = text.splitlines()
    config.line_count = len(lines)
    # stack frames: ("config", Section) | ("edit", Block) | ("wrapper", name) | ("vdom-edit", name)
    stack: list[tuple[str, object]] = []
    current_scope: str | None = None

    def open_section() -> Section | None:
        for kind, obj in reversed(stack):
            if kind == "config":
                return obj                      # type: ignore[return-value]
        return None

    def problem(number: int, text_: str, what: str) -> None:
        section = open_section()
        entry = {"line": number, "text": text_, "problem": what, "section": section.path if section else None,
                 "structural": what in STRUCTURAL}
        config.problems.append(entry)
        if section is not None:
            section.problems.append(entry)

    def top_block() -> Block | None:
        for kind, obj in reversed(stack):
            if kind == "edit":
                return obj                      # type: ignore[return-value]
            if kind == "config":
                section = obj                   # type: ignore[assignment]
                if section.body is None:        # type: ignore[union-attr]
                    section.body = Block(None, section.line)   # type: ignore[union-attr]
                return section.body             # type: ignore[union-attr]
            return None
        return None

    for number, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = _split(stripped)
        if not parts:
            continue
        word = parts[0]
        if word == "config":
            path = " ".join(parts[1:])
            if path == "global" and not stack:
                stack.append(("wrapper", "global"))
                current_scope = "global"
                continue
            if path == "vdom" and not stack:
                stack.append(("wrapper", "vdom"))
                continue
            section = Section(path=path, scope=current_scope, line=number)
            parent = top_block()
            if parent is not None:
                parent.children.append(section)   # nested table inside an edit / section
            else:
                config.sections.append(section)
            stack.append(("config", section))
        elif word == "edit":
            name = " ".join(parts[1:]) if len(parts) > 1 else ""
            if stack and stack[-1][0] == "wrapper" and stack[-1][1] == "vdom":
                current_scope = name            # `config vdom` → `edit root`
                stack.append(("vdom-edit", name))
                continue
            if not stack or stack[-1][0] != "config":
                problem(number, stripped, "edit outside a config section")
                continue
            section = stack[-1][1]              # type: ignore[assignment]
            block = Block(name, number)
            if name in section.edits:           # type: ignore[union-attr]
                problem(number, stripped, "edit name repeated in the same section")
            section.edits[name] = block         # type: ignore[union-attr]
            section.edit_order.append(name)     # type: ignore[union-attr]
            stack.append(("edit", block))
        elif word in ("set", "unset", "append", "unselect"):
            if len(parts) < 2:
                problem(number, stripped, f"{word} without a key")
                continue
            block = top_block()
            if block is None:
                problem(number, stripped, "set outside any section")
                continue
            key, values = parts[1], parts[2:]
            previous = block.settings.get(key)
            if word == "set":
                if previous is not None:
                    block.repeated.setdefault(key, [previous.line]).append(number)
                block.settings[key] = Setting(key, values, number)
            elif word == "unset":
                block.settings[key] = Setting(key, [], number, unset=True)
            elif previous is None:              # append/unselect to a value the text never set
                block.settings[key] = Setting(key, values if word == "append" else [], number, partial=True)
            else:
                merged = previous.values + values if word == "append" else [v for v in previous.values if v not in values]
                block.settings[key] = Setting(key, merged, number, unset=False, lines=previous.lines + [number],
                                              partial=previous.partial)
        elif word == "next":
            if stack and stack[-1][0] == "edit":
                _, block = stack.pop()
                block.end_line = number         # type: ignore[union-attr]
            elif stack and stack[-1][0] == "vdom-edit":
                stack.pop()
                current_scope = None
            else:
                problem(number, stripped, "next without edit")
        elif word == "end":
            if stack and stack[-1][0] == "config":
                _, section = stack.pop()
                section.end_line = number       # type: ignore[union-attr]
            elif stack and stack[-1][0] == "wrapper":
                stack.pop()
                current_scope = None
            else:
                problem(number, stripped, "end without config")
        else:
            problem(number, stripped, "unrecognised line")
    while stack:
        kind, obj = stack.pop()
        if kind == "config":
            entry = {"line": obj.line, "text": f"config {obj.path}", "problem": "section not closed",   # type: ignore[union-attr]
                     "section": obj.path, "structural": True}                                            # type: ignore[union-attr]
            config.problems.append(entry)
            obj.problems.append(entry)          # type: ignore[union-attr]
        elif kind == "edit":
            section = open_section()
            entry = {"line": obj.line, "text": f"edit {obj.name}", "problem": "edit not closed",         # type: ignore[union-attr]
                     "section": section.path if section else None, "structural": True}
            config.problems.append(entry)
            if section is not None:
                section.problems.append(entry)
    return config


def is_fortios(text: str) -> bool:
    return bool(re.search(r"^\s*config (system|firewall|router|vdom|global)\b", text, re.M))
