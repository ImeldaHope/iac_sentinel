"""Edge cases beyond the two-fixture pairs."""

from pathlib import Path

from iac_sentinel.parsing import parse_text
from iac_sentinel.rules import RULES, ScanContext
from iac_sentinel.models import Hit, Unresolved


def run(rule_id: str, text: str, name: str = "main.tf"):
    kind = "terraform" if name.endswith(".tf") else "docker"
    parsed = parse_text(Path(name), kind, text)
    ctx = ScanContext([parsed] if kind == "terraform" else [])
    return list(RULES[rule_id].check(parsed, ctx))


def test_iam_heredoc_policy():
    hits = run("IAM-001", '''resource "aws_iam_role_policy" "r" {
  role   = "r"
  policy = <<EOF
{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
EOF
}
''')
    assert [type(h) for h in hits] == [Hit]
    assert hits[0].line == 4


def test_iam_policy_document_statement():
    hits = run("IAM-001", '''data "aws_iam_policy_document" "admin" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}
''')
    assert hits == [Hit(3, "data.aws_iam_policy_document.admin")]


def test_iam_deny_star_is_fine():
    assert run("IAM-001", '''resource "aws_iam_policy" "p" {
  policy = jsonencode({ Statement = [{ Effect = "Deny", Action = "*", Resource = "*" }] })
}
''') == []


def test_iam_policy_from_reference_is_unresolved():
    hits = run("IAM-001", '''resource "aws_iam_policy" "p" {
  policy = data.aws_iam_policy_document.x.json
}
''')
    assert len(hits) == 1 and isinstance(hits[0], Unresolved)


def test_sg_all_protocols_counts_as_ssh():
    hits = run("SG-001", '''resource "aws_security_group" "all" {
  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
''')
    assert hits == [Hit(6, "aws_security_group.all")]
    assert run("SG-002", '''resource "aws_vpc_security_group_ingress_rule" "web" {
  from_port   = 443
  to_port     = 443
  ip_protocol = "tcp"
  cidr_ipv4   = "0.0.0.0/0"
}
''') == [Hit(5, "aws_vpc_security_group_ingress_rule.web")]


def test_inline_encryption_satisfies_s3_002():
    assert run("S3-002", '''resource "aws_s3_bucket" "b" {
  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "AES256"
      }
    }
  }
}
''') == []


def test_secret_value_pattern_in_any_variable_name():
    assert run("TF-001", 'variable "region_cfg" {\n  default = "AKIAABCDEFGHIJKLMNOP"\n}\n') \
        == [Hit(2, "var.region_cfg")]


def test_dockerfile_stage_alias_and_scratch_are_not_unpinned():
    text = "FROM golang:1.23 AS build\nRUN go build\nFROM build AS test\nFROM scratch\n" \
           "COPY --from=build /app /app\nUSER 10001\n"
    assert run("DK-002", text, "Dockerfile") == []
    assert run("DK-002", "FROM ubuntu\n", "Dockerfile") == [Hit(1, "stage 0")]


def test_dockerfile_last_user_root_and_continuations():
    text = "FROM alpine:3.20\nUSER app\nRUN apk add \\\n    curl\nUSER root\n"
    assert run("DK-001", text, "Dockerfile") == [Hit(5, "stage 0")]


def test_add_with_checksum_is_fine():
    text = "FROM alpine:3.20\nADD --checksum=sha256:abc https://example.com/x /x\nUSER nobody\n"
    assert run("DK-003", text, "Dockerfile") == []
