"""Dockerfile rules."""

from __future__ import annotations

import re
import shlex

from ..models import Hit, Severity, Unresolved
from ..parsing.dockerfile import DockerFile
from . import ScanContext, rule

ROOT_USERS = {"root", "0"}


def stage_label(df: DockerFile, index: int) -> str:
    from_args = df.stages()[index][0].args.split()
    if len(from_args) >= 3 and from_args[-2].lower() == "as":
        return f"stage {from_args[-1]}"
    return f"stage {index}"


@rule(
    "DK-001", Severity.MEDIUM, "Container runs as root", "docker",
    """The final stage has no USER instruction, or its last USER is root, so the
    container's main process runs as root. A compromised application then has
    root inside the container, which makes tampering with mounted volumes and
    escaping to the host much easier. Create an unprivileged user and switch to
    it with USER before the entrypoint.""",
)
def runs_as_root(df: DockerFile, ctx: ScanContext):
    stages = df.stages()
    final = stages[-1]
    label = stage_label(df, len(stages) - 1)
    users = [i for i in final if i.name == "USER"]
    if not users:
        yield Hit(final[0].line, label)
        return
    last = users[-1]
    user = last.args.split(":")[0].strip()
    if "$" in user:
        yield Unresolved(last.line, label, last.args)
    elif user in ROOT_USERS:
        yield Hit(last.line, label)


def image_reference(from_args: str) -> str:
    return next((a for a in from_args.split() if not a.startswith("--")), "")


@rule(
    "DK-002", Severity.LOW, "Base image unpinned or latest", "docker",
    """The FROM image has no tag or uses latest, so each build can pull a
    different image. Builds stop being reproducible and an upstream change, or
    a compromised tag, reaches you silently. Pin a specific version tag, and a
    digest (@sha256:...) where you need the build to be exact.""",
)
def unpinned_base(df: DockerFile, ctx: ScanContext):
    aliases: set[str] = set()
    for index, stage in enumerate(df.stages()):
        instruction = stage[0]
        image = image_reference(instruction.args)
        earlier_stages = set(aliases)
        words = instruction.args.split()
        if len(words) >= 3 and words[-2].lower() == "as":
            aliases.add(words[-1].lower())
        if image.lower() == "scratch" or image.lower() in earlier_stages:
            continue
        if "$" in image:
            yield Unresolved(instruction.line, stage_label(df, index), image)
            continue
        if "@sha256:" in image:
            continue
        name = image.rsplit("/", 1)[-1]
        tag = name.split(":", 1)[1] if ":" in name else ""
        if tag in ("", "latest"):
            yield Hit(instruction.line, stage_label(df, index))


SECRET_KEY = re.compile(r"(passw(or)?d|secret|token|api_?key|access_?key|private_?key)", re.I)


def env_pairs(args: str) -> list[tuple[str, str]]:
    """ENV a=b c="d e" or the legacy ENV a b."""
    try:
        words = shlex.split(args)
    except ValueError:
        words = args.split()
    if words and "=" not in words[0]:
        return [(words[0], " ".join(words[1:]))]
    return [tuple(w.split("=", 1)) for w in words if "=" in w]  # type: ignore[misc]


@rule(
    "DK-003", Severity.MEDIUM, "Remote ADD or secret in ENV", "docker",
    """ADD with a URL downloads content at build time without verifying it, and
    ENV with a credential bakes the secret into every layer, readable by anyone
    who can pull the image. Use ADD --checksum or download and verify the file
    in a RUN step. Pass secrets at run time, or at build time with
    RUN --mount=type=secret.""",
)
def remote_add_or_env_secret(df: DockerFile, ctx: ScanContext):
    for index, stage in enumerate(df.stages()):
        label = stage_label(df, index)
        for instruction in stage:
            if instruction.name == "ADD":
                words = instruction.args.split()
                if any(w.startswith("--checksum") for w in words):
                    continue
                sources = [w for w in words if not w.startswith("--")][:-1]
                if any(re.match(r"https?://", s) for s in sources):
                    yield Hit(instruction.line, label)
            elif instruction.name == "ENV":
                for key, value in env_pairs(instruction.args):
                    if not SECRET_KEY.search(key) or not value.strip():
                        continue
                    if "$" in value:
                        yield Unresolved(instruction.line, label, f"{key}={value}")
                    else:
                        yield Hit(instruction.line, label)
                        break
