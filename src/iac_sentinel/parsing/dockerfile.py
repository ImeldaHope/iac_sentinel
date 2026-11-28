"""A small line parser for Dockerfiles.

It joins backslash continuations, skips comments, follows RUN heredocs, and
records the line each instruction starts on. Strict mode rejects anything that
does not begin with a known instruction, which is what "parses" means for a fix.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

INSTRUCTIONS = {
    "ADD", "ARG", "CMD", "COPY", "ENTRYPOINT", "ENV", "EXPOSE", "FROM", "HEALTHCHECK",
    "LABEL", "MAINTAINER", "ONBUILD", "RUN", "SHELL", "STOPSIGNAL", "USER", "VOLUME",
    "WORKDIR",
}
HEREDOC = re.compile(r"<<-?[\"']?([A-Za-z_][A-Za-z0-9_]*)[\"']?")


@dataclass
class Instruction:
    name: str
    args: str
    line: int
    end_line: int


@dataclass
class DockerFile:
    path: Path
    text: str
    instructions: list[Instruction]
    lines: list[str] = field(init=False)

    def __post_init__(self) -> None:
        self.lines = self.text.splitlines()

    def stages(self) -> list[list[Instruction]]:
        """Instructions grouped by FROM; anything before the first FROM is dropped."""
        stages: list[list[Instruction]] = []
        for instruction in self.instructions:
            if instruction.name == "FROM":
                stages.append([instruction])
            elif stages:
                stages[-1].append(instruction)
        return stages


class DockerfileSyntaxError(ValueError):
    pass


def parse_dockerfile(path: Path, text: str) -> DockerFile:
    lines = text.splitlines()
    instructions: list[Instruction] = []
    index = 0
    while index < len(lines):
        raw = lines[index]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            index += 1
            continue
        start = index + 1
        parts = [stripped]
        while parts[-1].endswith("\\") and index + 1 < len(lines):
            parts[-1] = parts[-1][:-1].rstrip()
            index += 1
            nxt = lines[index].strip()
            if nxt.startswith("#"):
                continue
            parts.append(nxt)
        logical = " ".join(p for p in parts if p)
        word, _, args = logical.partition(" ")
        name = word.upper()
        if name not in INSTRUCTIONS:
            raise DockerfileSyntaxError(f"line {start}: unknown instruction {word!r}")
        marker = HEREDOC.search(args) if name in {"RUN", "COPY"} else None
        if marker:
            terminator = marker.group(1)
            while index + 1 < len(lines) and lines[index + 1].strip() != terminator:
                index += 1
            index += 1  # the terminator line
            if index >= len(lines):
                raise DockerfileSyntaxError(f"line {start}: unterminated heredoc {terminator}")
        instructions.append(Instruction(name, args.strip(), start, index + 1))
        index += 1
    if not any(i.name == "FROM" for i in instructions):
        raise DockerfileSyntaxError("no FROM instruction")
    return DockerFile(path, text, instructions)
