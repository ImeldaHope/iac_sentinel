"""Terraform rules (AWS provider)."""

from __future__ import annotations

import ast
import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any, Iterator

from ..models import Hit, Severity, Unresolved
from ..parsing.terraform import Block, TerraformFile, is_expression, nested_blocks
from . import ScanContext, rule

PUBLIC_ACLS = {"public-read", "public-read-write"}
WORLD = {"0.0.0.0/0", "::/0"}
ADMIN_PORTS = (22, 3389)


@rule(
    "S3-001", Severity.HIGH, "Bucket is publicly readable or writable", "terraform",
    """An S3 bucket ACL of public-read or public-read-write grants access to
    everyone on the internet. Anyone can then list and download every object,
    and with public-read-write also upload or overwrite them. Use "private" and
    grant access deliberately through a bucket policy or CloudFront.""",
)
def s3_public_acl(tf: TerraformFile, ctx: ScanContext):
    for block in tf.resources("aws_s3_bucket_acl", "aws_s3_bucket"):
        acl = block.body.get("acl")
        if acl is None:
            continue
        line = tf.attr_line(block.start, block.end, "acl")
        if is_expression(acl):
            yield Unresolved(line, block.label, acl)
        elif acl in PUBLIC_ACLS:
            yield Hit(line, block.label)


# --- security groups -------------------------------------------------------


@dataclass
class Ingress:
    resource: str
    start: int
    end: int
    body: dict[str, Any]
    cidr_attrs: tuple[str, ...]
    protocol_attr: str


def ingress_rules(tf: TerraformFile) -> Iterator[Ingress]:
    for block in tf.resources("aws_security_group"):
        for ingress in nested_blocks(block.body, "ingress"):
            yield Ingress(
                block.label, ingress.get("__start_line__", block.start),
                ingress.get("__end_line__", block.end), ingress,
                ("cidr_blocks", "ipv6_cidr_blocks"), "protocol",
            )
    for block in tf.resources("aws_security_group_rule"):
        if block.body.get("type") == "ingress":
            yield Ingress(block.label, block.start, block.end, block.body,
                          ("cidr_blocks", "ipv6_cidr_blocks"), "protocol")
    for block in tf.resources("aws_vpc_security_group_ingress_rule"):
        yield Ingress(block.label, block.start, block.end, block.body,
                      ("cidr_ipv4", "cidr_ipv6"), "ip_protocol")


def world_open(tf: TerraformFile, ingress: Ingress) -> tuple[int, str | None] | None:
    """(line of the cidr attribute, unresolved expression or None) if the rule
    is open to the world or might be; None if it is not."""
    for attr in ingress.cidr_attrs:
        value = ingress.body.get(attr)
        if value is None:
            continue
        line = tf.attr_line(ingress.start, ingress.end, attr)
        if is_expression(value):
            return line, value
        wants_list = attr.endswith("_blocks")
        if wants_list != isinstance(value, list):
            return line, f"{attr} = {value!r} (not a {'list' if wants_list else 'string'})"
        values = value if wants_list else [value]
        if any(v in WORLD for v in values):
            return line, None
        for v in values:
            if is_expression(v):
                return line, v
            if not valid_cidr(v):
                return line, f"{v!r} (not a CIDR)"
    return None


def valid_cidr(value: Any) -> bool:
    try:
        ipaddress.ip_network(str(value), strict=False)
    except ValueError:
        return False
    return True


def port_range(ingress: Ingress) -> tuple[int, int] | str:
    """Inclusive port range, or the expression that prevented evaluating it."""
    protocol = str(ingress.body.get(ingress.protocol_attr, "tcp")).lower()
    if protocol in {"-1", "all"}:
        return 0, 65535
    low, high = ingress.body.get("from_port"), ingress.body.get("to_port")
    for value in (low, high):
        if is_expression(value):
            return value
    try:
        return int(low), int(high)
    except (TypeError, ValueError):
        return 0, 65535  # no ports given: the whole protocol is open


def covers_admin_port(ports: tuple[int, int]) -> bool:
    return any(ports[0] <= p <= ports[1] for p in ADMIN_PORTS)


@rule(
    "SG-001", Severity.HIGH, "SSH or RDP open to the internet", "terraform",
    """A security group ingress rule allows 0.0.0.0/0 (or ::/0) to reach port 22
    (SSH) or 3389 (RDP). These ports are scanned constantly and brute-forced
    within minutes of being exposed. Restrict the source to known address
    ranges or a bastion's security group, or use Session Manager instead.""",
)
def sg_admin_ports_open(tf: TerraformFile, ctx: ScanContext):
    for ingress in ingress_rules(tf):
        opened = world_open(tf, ingress)
        if opened is None:
            continue
        line, cidr_expr = opened
        ports = port_range(ingress)
        if isinstance(ports, str):
            if cidr_expr is None:
                yield Unresolved(line, ingress.resource, ports)
            continue
        if not covers_admin_port(ports):
            continue
        if cidr_expr is not None:
            yield Unresolved(line, ingress.resource, cidr_expr)
        else:
            yield Hit(line, ingress.resource)


@rule(
    "SG-002", Severity.MEDIUM, "Port open to the internet", "terraform",
    """A security group ingress rule allows 0.0.0.0/0 (or ::/0) to reach a port
    other than SSH or RDP. Anything listening there is reachable by the whole
    internet, including services that were only meant for internal use. Limit
    the source to the networks that need it, or put the service behind a load
    balancer that is meant to be public.""",
)
def sg_port_open(tf: TerraformFile, ctx: ScanContext):
    for ingress in ingress_rules(tf):
        opened = world_open(tf, ingress)
        if opened is None:
            continue
        line, cidr_expr = opened
        ports = port_range(ingress)
        if isinstance(ports, str) or covers_admin_port(ports):
            continue  # SG-001 reports these
        if cidr_expr is not None:
            yield Unresolved(line, ingress.resource, cidr_expr)
        else:
            yield Hit(line, ingress.resource)


# --- S3 encryption ---------------------------------------------------------


def encrypted_bucket_refs(ctx: ScanContext) -> set[str]:
    """Bucket references and names covered by a separate encryption resource."""
    refs: set[str] = set()
    for tf in ctx.terraform_files:
        for block in tf.resources("aws_s3_bucket_server_side_encryption_configuration"):
            bucket = str(block.body.get("bucket", ""))
            refs.add(bucket.removeprefix("${").removesuffix("}"))
    return refs


@rule(
    "S3-002", Severity.MEDIUM, "Bucket without server-side encryption", "terraform",
    """The S3 bucket has no server-side encryption configuration, neither inline
    nor as an aws_s3_bucket_server_side_encryption_configuration resource. AWS
    applies SSE-S3 by default to new objects, but without an explicit setting
    you cannot require KMS keys, audit key use, or rely on the configuration
    surviving changes. Declare the encryption you intend so it is reviewed and
    enforced as code.""",
)
def s3_no_encryption(tf: TerraformFile, ctx: ScanContext):
    refs = encrypted_bucket_refs(ctx)
    for block in tf.resources("aws_s3_bucket"):
        if nested_blocks(block.body, "server_side_encryption_configuration"):
            continue
        name = block.body.get("bucket")
        covered = any(ref.startswith(f"aws_s3_bucket.{block.name}.") for ref in refs)
        if covered or (isinstance(name, str) and name in refs):
            continue
        yield Hit(block.start, block.label)


# --- IAM -------------------------------------------------------------------

POLICY_RESOURCES = ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy",
                    "aws_iam_group_policy")


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def literal_policy(value: Any) -> dict | str:
    """The policy document as a dict, or the expression we could not evaluate."""
    if isinstance(value, dict):
        return value
    if not isinstance(value, str):
        return str(value)
    text = value.strip()
    if text.startswith("${jsonencode(") and text.endswith(")}"):
        # python-hcl2 renders a jsonencode() argument as a Python literal.
        try:
            parsed = ast.literal_eval(text[len("${jsonencode("):-2])
        except (ValueError, SyntaxError):
            return value
        return parsed if isinstance(parsed, dict) else value
    if "${" in text:
        return value
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return value
    return parsed if isinstance(parsed, dict) else value


def admin_statement(statement: dict, action_key: str, resource_key: str) -> bool:
    effect = str(statement.get("Effect", statement.get("effect", "Allow")))
    return (effect.lower() == "allow"
            and "*" in as_list(statement.get(action_key))
            and "*" in as_list(statement.get(resource_key)))


@rule(
    "IAM-001", Severity.HIGH, "Policy allows every action on every resource", "terraform",
    """An IAM policy statement allows Action "*" on Resource "*", which is full
    administrator access. Whoever holds this policy, or steals the credentials
    of something that does, can do anything in the account, including deleting
    data and creating new users. Grant only the actions and resources the
    workload actually needs.""",
)
def iam_admin_policy(tf: TerraformFile, ctx: ScanContext):
    for block in tf.resources(*POLICY_RESOURCES):
        if "policy" not in block.body:
            continue
        policy = literal_policy(block.body["policy"])
        if isinstance(policy, str):
            line = tf.attr_line(block.start, block.end, "policy")
            yield Unresolved(line, block.label, policy[:80])
            continue
        statements = [s for s in as_list(policy.get("Statement")) if isinstance(s, dict)]
        if any(admin_statement(s, "Action", "Resource") for s in statements):
            line = tf.find_line(block.start, block.end, r'"?Action"?\s*[=:]\s*\[?\s*"\*"',
                                default=tf.attr_line(block.start, block.end, "policy"))
            yield Hit(line, block.label)
    for block in tf.blocks("data"):
        if block.type != "aws_iam_policy_document":
            continue
        for statement in nested_blocks(block.body, "statement"):
            if admin_statement(statement, "actions", "resources"):
                start = statement.get("__start_line__", block.start)
                end = statement.get("__end_line__", block.end)
                yield Hit(tf.attr_line(start, end, "actions"), block.label)


# --- RDS -------------------------------------------------------------------


@rule(
    "RDS-001", Severity.HIGH, "Database instance is publicly accessible", "terraform",
    """The database instance has publicly_accessible = true, so it gets a public
    DNS name and address that resolve from the internet. Its only remaining
    protection is the security group and the database password. Set
    publicly_accessible to false and reach the database from inside the VPC.""",
)
def rds_public(tf: TerraformFile, ctx: ScanContext):
    for block in tf.resources("aws_db_instance", "aws_rds_cluster_instance"):
        value = block.body.get("publicly_accessible")
        if value is None:
            continue
        line = tf.attr_line(block.start, block.end, "publicly_accessible")
        if is_expression(value):
            yield Unresolved(line, block.label, value)
        elif value is True or str(value).lower() == "true":
            yield Hit(line, block.label)


# --- secrets in variables --------------------------------------------------

SECRET_NAME = re.compile(
    r"(passw(or)?d|secret|token|api_?key|access_?key|private_?key|credential)", re.I)
SECRET_VALUE = re.compile(
    r"(AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{30,}"
    r"|xox[abposr]-[A-Za-z0-9-]{10,})")


@rule(
    "TF-001", Severity.HIGH, "Secret-looking literal in a variable default", "terraform",
    """A variable whose name or default value looks like a credential has a
    literal default. The secret is then stored in version control and in every
    plan and state file, where anyone with read access can copy it. Remove the
    default and supply the value from a secrets manager or a TF_VAR_
    environment variable at apply time.""",
)
def tf_secret_default(tf: TerraformFile, ctx: ScanContext):
    for block in tf.blocks("variable"):
        default = block.body.get("default")
        if not isinstance(default, str) or not default.strip() or is_expression(default):
            continue
        if SECRET_NAME.search(block.name) or SECRET_VALUE.search(default):
            yield Hit(tf.attr_line(block.start, block.end, "default"), block.label)
