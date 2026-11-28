"""Edge cases of the terraform pack beyond its examples."""

from __future__ import annotations

import pytest

from codeveto.engine import CoverageStatus, DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules
from codeveto.rules.terraform import _open_ended

REGISTRY = load_rules()
F = FileChange.from_texts
SRC = "infra/main.tf"


def _review(*files: FileChange, allow_rule_issues: bool = False) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    if not allow_rule_issues:
        assert not [i for i in result.issues if i.kind.startswith("rule")], result.issues
    return result


def _found(text: str, rule: str, path: str = SRC, old: str | None = None) -> list[tuple]:
    return [
        (f.line, f.severity.value) for f in _review(F(path, old, text)).findings if f.rule == rule
    ]


def _lines(text: str, rule: str, path: str = SRC, old: str | None = None) -> list[int]:
    return [line for line, _ in _found(text, rule, path, old)]


def _pack(text: str, path: str = SRC, old: str | None = None) -> list[tuple[str, int]]:
    return [
        (f.rule, f.line)
        for f in _review(F(path, old, text)).findings
        if f.rule.startswith("terraform/")
    ]


SSH_GROUP = (
    'resource "aws_security_group" "bastion" {\n'
    '  name = "bastion"\n'
    "  ingress {\n"
    "    from_port   = 22\n"
    "    to_port     = 22\n"
    '    protocol    = "tcp"\n'
    '    cidr_blocks = ["0.0.0.0/0"]\n'
    "  }\n"
    "}\n"
)


# --- Block reader -------------------------------------------------------------------------


def test_strings_comments_and_heredoc_text_are_not_code() -> None:
    text = (
        '# acl = "public-read"\n'
        "/* publicly_accessible = true */\n"
        'resource "aws_db_instance" "db" {\n'
        '  identifier        = "db"\n'
        '  tags              = { Note = "publicly_accessible = true" }\n'
        "  storage_encrypted = true\n"
        "}\n"
        "locals {\n"
        "  readme = <<-EOT\n"
        '    resource "aws_s3_bucket_acl" "x" {\n'
        '      acl = "public-read"\n'
        "    }\n"
        "  EOT\n"
        "}\n"
    )
    assert _pack(text) == []


def test_multi_line_values_and_crlf() -> None:
    text = (
        'resource "aws_security_group_rule" "ssh" {\r\n'
        '  type      = "ingress"\r\n'
        "  from_port = 22\r\n"
        "  to_port   = 22\r\n"
        '  protocol  = "tcp"\r\n'
        "  cidr_blocks = [\r\n"
        '    "10.0.0.0/8",\r\n'
        '    "0.0.0.0/0",\r\n'
        "  ]\r\n"
        "  security_group_id = aws_security_group.x.id\r\n"
        "}\r\n"
    )
    assert _lines(text, "terraform/open-admin-ingress") == [1]


def test_single_line_blocks_and_nested_objects() -> None:
    text = (
        'resource "aws_db_instance" "a" { publicly_accessible = true }\n'
        'resource "aws_db_instance" "b" {\n'
        '  tags = { for k, v in var.tags : k => v if v != "" }\n'
        "  publicly_accessible = true\n"
        "  storage_encrypted   = true\n"
        "}\n"
    )
    assert _lines(text, "terraform/public-database") == [1, 4]


def test_unbalanced_braces_make_the_file_partial() -> None:
    text = 'resource "aws_db_instance" "db" {\n  publicly_accessible = true\n'
    result = _review(F(SRC, None, text))
    assert [f.line for f in result.findings if f.rule == "terraform/public-database"] == [2]
    (coverage,) = result.coverage
    assert coverage.status is CoverageStatus.PARTIAL
    assert any("Terraform block structure" in r for r in coverage.reasons)


def test_test_files_and_vendored_modules_are_quiet() -> None:
    for path in (
        "tests/fixtures/main.tf",
        "tests/public.tftest.hcl",
        ".terraform/modules/x/main.tf",
    ):
        assert _pack(SSH_GROUP, path=path) == [], path


def test_tfvars_root_attributes_are_not_resources() -> None:
    assert _pack('publicly_accessible = true\nacl = "public-read"\n', path="prod.tfvars") == []


# --- Existing debt and anchoring ----------------------------------------------------------


def test_unrelated_edit_inside_an_open_ingress_block_is_quiet() -> None:
    new = SSH_GROUP.replace(
        '    protocol    = "tcp"\n', '    description = "ops"\n    protocol    = "tcp"\n'
    )
    assert _pack(new, old=SSH_GROUP) == []
    renamed = SSH_GROUP.replace('name = "bastion"', 'name = "jump-host"')
    assert _pack(renamed, old=SSH_GROUP) == []


def test_port_change_to_ssh_is_reported_on_the_changed_line() -> None:
    old = SSH_GROUP.replace("= 22", "= 8443")
    assert _found(SSH_GROUP, "terraform/open-admin-ingress", old=old) == [(4, "error")]
    assert _lines(SSH_GROUP, "terraform/open-ingress", old=old) == []


def test_cidr_widened_is_reported() -> None:
    old = SSH_GROUP.replace("0.0.0.0/0", "10.0.0.0/8")
    assert _lines(SSH_GROUP, "terraform/open-admin-ingress", old=old) == [7]


def test_deleted_deny_effect_is_reported() -> None:
    old = (
        'data "aws_iam_policy_document" "p" {\n'
        "  statement {\n"
        '    sid       = "Guard"\n'
        '    effect    = "Deny"\n'
        '    actions   = ["*"]\n'
        '    resources = ["*"]\n'
        "  }\n"
        "}\n"
    )
    new = old.replace('    effect    = "Deny"\n', "")
    assert _found(new, "terraform/iam-wildcard", old=old) == [(3, "error")]
    unrelated = new.replace('    sid       = "Guard"\n', "")
    assert _lines(unrelated, "terraform/iam-wildcard", old=new) == []


def test_removed_encryption_is_reported() -> None:
    old = (
        'resource "aws_db_instance" "db" {\n'
        '  identifier        = "db"\n'
        "  storage_encrypted = true\n"
        "}\n"
    )
    new = old.replace("  storage_encrypted = true\n", "")
    assert _lines(new, "terraform/unencrypted-storage", old=old) == [2]
    tagged = new.replace('"db"\n', '"db"\n  tags = {}\n', 1)
    assert _lines(tagged, "terraform/unencrypted-storage", old=new) == []


# --- Rules --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ports", "rule", "severity"),
    [
        (
            'from_port = 0\n  to_port = 0\n  protocol = "-1"',
            "terraform/open-admin-ingress",
            "error",
        ),
        (
            'from_port = 0\n  to_port = 65535\n  protocol = "tcp"',
            "terraform/open-admin-ingress",
            "error",
        ),
        (
            'from_port = 3000\n  to_port = 4000\n  protocol = "tcp"',
            "terraform/open-admin-ingress",
            "error",
        ),
        (
            'from_port = 3389\n  to_port = 3389\n  protocol = "udp"',
            "terraform/open-admin-ingress",
            "error",
        ),
        (
            'from_port = 6379\n  to_port = 6379\n  protocol = "tcp"',
            "terraform/open-ingress",
            "warning",
        ),
        (
            'from_port = var.port\n  to_port = var.port\n  protocol = "tcp"',
            "terraform/open-ingress",
            "warning",
        ),
    ],
)
def test_ingress_classification(ports: str, rule: str, severity: str) -> None:
    text = (
        'resource "aws_security_group_rule" "r" {\n'
        '  type = "ingress"\n'
        f"  {ports}\n"
        '  cidr_blocks = ["0.0.0.0/0"]\n'
        "}\n"
    )
    findings = [(f.rule, f.severity.value) for f in _review(F(SRC, None, text)).findings]
    assert (rule, severity) in findings
    other = {"terraform/open-admin-ingress", "terraform/open-ingress"} - {rule}
    assert not [f for f in findings if f[0] in other]


def test_ingress_quiet_cases() -> None:
    text = (
        'resource "aws_security_group_rule" "egress" {\n'
        '  type = "egress"\n'
        "  from_port = 0\n"
        "  to_port = 0\n"
        '  protocol = "-1"\n'
        '  cidr_blocks = ["0.0.0.0/0"]\n'
        "}\n"
        'resource "aws_security_group_rule" "https" {\n'
        '  type = "ingress"\n'
        "  from_port = 443\n"
        "  to_port = 443\n"
        '  protocol = "tcp"\n'
        '  cidr_blocks = ["0.0.0.0/0"]\n'
        "}\n"
        'resource "aws_security_group_rule" "computed" {\n'
        '  type = "ingress"\n'
        "  from_port = 22\n"
        "  to_port = 22\n"
        '  protocol = "tcp"\n'
        "  cidr_blocks = var.admin_cidrs\n"
        "}\n"
        'resource "aws_security_group" "dyn" {\n'
        '  dynamic "ingress" {\n'
        "    for_each = var.rules\n"
        "    content {\n"
        "      from_port   = 22\n"
        "      to_port     = 22\n"
        '      protocol    = "tcp"\n'
        '      cidr_blocks = ["0.0.0.0/0"]\n'
        "    }\n"
        "  }\n"
        "}\n"
    )
    assert [r for r, _ in _pack(text) if "ingress" in r] == []


def test_gcp_and_azure_rules() -> None:
    text = (
        'resource "google_compute_firewall" "all" {\n'
        '  source_ranges = ["0.0.0.0/0"]\n'
        '  allow { protocol = "all" }\n'
        "}\n"
        'resource "google_compute_firewall" "egress" {\n'
        '  direction          = "EGRESS"\n'
        '  destination_ranges = ["0.0.0.0/0"]\n'
        '  allow { protocol = "tcp" }\n'
        "}\n"
        'resource "azurerm_network_security_group" "nsg" {\n'
        "  security_rule {\n"
        '    name                       = "rdp"\n'
        '    direction                  = "Inbound"\n'
        '    access                     = "Allow"\n'
        '    protocol                   = "Tcp"\n'
        '    source_address_prefix      = "*"\n'
        '    destination_port_range     = "3389"\n'
        "  }\n"
        "  security_rule {\n"
        '    name                       = "deny-all"\n'
        '    direction                  = "Inbound"\n'
        '    access                     = "Deny"\n'
        '    protocol                   = "*"\n'
        '    source_address_prefix      = "*"\n'
        '    destination_port_range     = "*"\n'
        "  }\n"
        "}\n"
    )
    assert _lines(text, "terraform/open-admin-ingress") == [1, 11]


def test_public_bucket_variants() -> None:
    text = (
        'resource "aws_s3_bucket_acl" "a" {\n'
        "  access_control_policy {\n"
        "    grant {\n"
        "      grantee {\n"
        '        type = "Group"\n'
        '        uri  = "http://acs.amazonaws.com/groups/global/AllUsers"\n'
        "      }\n"
        '      permission = "READ"\n'
        "    }\n"
        "  }\n"
        "}\n"
        'resource "google_storage_bucket_acl" "b" {\n'
        '  predefined_acl = "publicRead"\n'
        "}\n"
        'resource "azurerm_storage_container" "c" {\n'
        '  container_access_type = "private"\n'
        "}\n"
        'resource "azurerm_storage_container" "d" {\n'
        '  container_access_type = "blob"\n'
        "}\n"
    )
    assert _found(text, "terraform/public-bucket-acl") == [
        (6, "error"),
        (13, "error"),
        (19, "error"),
    ]


def test_iam_wildcard_forms() -> None:
    text = (
        'resource "aws_iam_policy" "p" {\n'
        "  policy = jsonencode({\n"
        "    Statement = [\n"
        '      { "Action" : "*", "Resource" : ["*"] },\n'
        '      { Effect = "Deny", Action = "*", Resource = "*" },\n'
        '      { Effect = var.effect, Action = "*", Resource = "*" },\n'
        '      { Effect = "Allow", Action = ["*"], NotResource = "*" },\n'
        "    ]\n"
        "  })\n"
        "}\n"
        'resource "aws_iam_role_policy" "q" {\n'
        "  policy = <<-EOT\n"
        "    {\n"
        '      "Statement": [{\n'
        '        "Effect": "Allow",\n'
        '        "Action": "*",\n'
        '        "Resource": ${jsonencode(var.arns)}\n'
        "      }]\n"
        "    }\n"
        "  EOT\n"
        "}\n"
    )
    assert _lines(text, "terraform/iam-wildcard") == [4]


def test_unencrypted_storage_exceptions() -> None:
    text = (
        'resource "aws_rds_cluster" "serverless" {\n'
        '  engine_mode = "serverless"\n'
        "}\n"
        'resource "aws_rds_cluster" "restored" {\n'
        "  snapshot_identifier = var.snapshot\n"
        "}\n"
        'resource "aws_db_instance" "aurora_member" {\n'
        '  engine = "aurora-postgresql"\n'
        "}\n"
        'resource "aws_instance" "web" {\n'
        "  root_block_device {\n"
        "    encrypted = false\n"
        "  }\n"
        "}\n"
        'resource "aws_kinesis_stream" "s" {\n'
        '  encryption_type = "NONE"\n'
        "}\n"
        'resource "aws_efs_file_system" "fs" {\n'
        "  encrypted = true\n"
        "}\n"
    )
    assert _lines(text, "terraform/unencrypted-storage") == [12, 16]


@pytest.mark.parametrize(
    ("constraint", "open_ended"),
    [
        (">= 5.0", True),
        ("> 2", True),
        ("~> 5", True),
        ("!= 5.1.0", True),
        (">= 5.0, != 5.1.0", True),
        ("~> 5.0", False),
        ("5.8.1", False),
        ("= 5.8.1", False),
        (">= 5.0, < 6.0", False),
        ("v1.2.3", False),
        ("latest", False),
        ("", False),
    ],
)
def test_module_constraints(constraint: str, open_ended: bool) -> None:
    assert _open_ended(constraint) is open_ended


def test_unpinned_module_and_deps_never_share_a_line() -> None:
    text = (
        'module "a" {\n'
        '  source  = "terraform-aws-modules/vpc/aws"\n'
        '  version = ">= 5.0"\n'
        "}\n"
        'module "b" {\n'
        '  source = "terraform-aws-modules/vpc/aws"\n'
        "}\n"
        'module "c" {\n'
        '  source  = "git::https://github.com/acme/net.git"\n'
        '  version = ">= 1.0"\n'
        "}\n"
        'module "d" {\n'
        '  source  = "app.terraform.io/acme/net/aws"\n'
        '  version = ">= 1.0"\n'
        "}\n"
    )
    findings = _review(F(SRC, None, text)).findings
    ours = sorted(f.line for f in findings if f.rule == "terraform/unpinned-module")
    theirs = {
        f.line for f in findings if f.rule in ("deps/unpinned-version", "deps/url-dependency")
    }
    assert ours == [3, 14]
    assert theirs == {6, 9}
