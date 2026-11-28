"""Examples for the terraform pack."""

from codeveto.rules.base import bad, good

EXAMPLES = {
    "terraform/public-bucket-acl": [
        bad(
            "infra/storage.tf",
            'resource "aws_s3_bucket" "reports" {\n'
            '  bucket = "acme-quarterly-reports"\n'
            "}\n"
            "\n"
            'resource "aws_s3_bucket_acl" "reports" {\n'
            "  bucket = aws_s3_bucket.reports.id\n"
            '  acl    = "public-read"  # expect\n'
            "}\n",
            note="Anyone on the internet can list and download the reports.",
        ),
        bad(
            "infra/gcs.tf",
            'resource "google_storage_bucket_iam_member" "assets" {\n'
            "  bucket = google_storage_bucket.assets.name\n"
            '  role   = "roles/storage.objectViewer"\n'
            '  member = "allUsers"  # expect\n'
            "}\n",
            note="The GCS equivalent of a public ACL.",
        ),
        bad(
            "infra/legacy.tf",
            'resource "aws_s3_bucket" "exports" {\n'
            '  bucket = "acme-exports"\n'
            '  acl    = "authenticated-read"  # expect\n'
            "}\n",
            note="Any AWS account, not only yours, may read it: reported as a warning.",
        ),
        good(
            "infra/storage.tf",
            '# Never acl = "public-read": the CDN reads through origin access.\n'
            'resource "aws_s3_bucket_acl" "reports" {\n'
            "  bucket = aws_s3_bucket.reports.id\n"
            '  acl    = "private"\n'
            "}\n",
            note="Private ACL; the public value only appears in a comment.",
        ),
        good(
            "infra/storage.tf",
            'resource "aws_s3_bucket_acl" "reports" {\n'
            "  bucket = aws_s3_bucket.reports.id\n"
            "  acl    = var.reports_acl\n"
            "}\n",
            note="A value from a variable is not judged.",
        ),
    ],
    "terraform/open-admin-ingress": [
        bad(
            "infra/bastion.tf",
            'resource "aws_security_group" "bastion" {\n'
            '  name   = "bastion"\n'
            "  vpc_id = module.vpc.vpc_id\n"
            "\n"
            "  ingress {  # expect\n"
            '    description = "SSH"\n'
            "    from_port   = 22\n"
            "    to_port     = 22\n"
            '    protocol    = "tcp"\n'
            '    cidr_blocks = ["0.0.0.0/0"]\n'
            "  }\n"
            "}\n",
            note="SSH reachable from the whole internet.",
        ),
        bad(
            "infra/debug.tf",
            'resource "aws_vpc_security_group_ingress_rule" "debug" {  # expect\n'
            "  security_group_id = aws_security_group.app.id\n"
            '  cidr_ipv6         = "::/0"\n'
            '  ip_protocol       = "-1"\n'
            "}\n",
            note="Every protocol and port open to all IPv6 addresses.",
        ),
        bad(
            "infra/web.tf",
            'resource "aws_security_group_rule" "web" {\n'
            '  type              = "ingress"\n'
            "  from_port         = 22  # expect\n"
            "  to_port           = 22\n"
            '  protocol          = "tcp"\n'
            '  cidr_blocks       = ["0.0.0.0/0"]\n'
            "  security_group_id = aws_security_group.web.id\n"
            "}\n",
            old='resource "aws_security_group_rule" "web" {\n'
            '  type              = "ingress"\n'
            "  from_port         = 443\n"
            "  to_port           = 443\n"
            '  protocol          = "tcp"\n'
            '  cidr_blocks       = ["0.0.0.0/0"]\n'
            "  security_group_id = aws_security_group.web.id\n"
            "}\n",
            note="An open HTTPS rule turned into an open SSH rule.",
        ),
        good(
            "infra/bastion.tf",
            'resource "aws_security_group" "bastion" {\n'
            '  name = "bastion"\n'
            "\n"
            "  ingress {\n"
            "    from_port   = 22\n"
            "    to_port     = 22\n"
            '    protocol    = "tcp"\n'
            '    cidr_blocks = ["10.20.0.0/16"]\n'
            "  }\n"
            "\n"
            "  egress {\n"
            "    from_port   = 0\n"
            "    to_port     = 0\n"
            '    protocol    = "-1"\n'
            '    cidr_blocks = ["0.0.0.0/0"]\n'
            "  }\n"
            "}\n",
            note="SSH from the VPC only; open egress is not ingress.",
        ),
        good(
            "infra/alb.tf",
            'resource "aws_security_group_rule" "https" {\n'
            '  type              = "ingress"\n'
            "  from_port         = 443\n"
            "  to_port           = 443\n"
            '  protocol          = "tcp"\n'
            '  cidr_blocks       = ["0.0.0.0/0"]\n'
            "  security_group_id = aws_security_group.alb.id\n"
            "}\n",
            note="HTTPS on a public load balancer is the intended exposure.",
        ),
    ],
    "terraform/open-ingress": [
        bad(
            "infra/db.tf",
            'resource "aws_security_group_rule" "postgres" {  # expect\n'
            '  type              = "ingress"\n'
            "  from_port         = 5432\n"
            "  to_port           = 5432\n"
            '  protocol          = "tcp"\n'
            '  cidr_blocks       = ["0.0.0.0/0"]\n'
            "  security_group_id = aws_security_group.db.id\n"
            "}\n",
            note="PostgreSQL reachable from the internet.",
        ),
        bad(
            "infra/firewall.tf",
            'resource "google_compute_firewall" "metrics" {  # expect\n'
            '  name          = "allow-metrics"\n'
            "  network       = google_compute_network.main.name\n"
            '  source_ranges = ["0.0.0.0/0"]\n'
            "\n"
            "  allow {\n"
            '    protocol = "tcp"\n'
            '    ports    = ["9090-9100"]\n'
            "  }\n"
            "}\n",
            note="Prometheus exporters open to everyone.",
        ),
        good(
            "infra/db.tf",
            'resource "aws_security_group_rule" "postgres" {\n'
            '  type              = "ingress"\n'
            "  from_port         = 5432\n"
            "  to_port           = 5432\n"
            '  protocol          = "tcp"\n'
            "  cidr_blocks       = [module.vpc.vpc_cidr_block]\n"
            "  security_group_id = aws_security_group.db.id\n"
            "}\n",
            note="From the VPC only.",
        ),
        good(
            "infra/alb.tf",
            'resource "aws_security_group" "alb" {\n'
            "  ingress {\n"
            "    from_port   = 80\n"
            "    to_port     = 80\n"
            '    protocol    = "tcp"\n'
            '    cidr_blocks = ["0.0.0.0/0"]\n'
            "  }\n"
            "  ingress {\n"
            '    description = "ICMP path MTU discovery"\n'
            "    from_port   = 3\n"
            "    to_port     = 4\n"
            '    protocol    = "icmp"\n'
            '    cidr_blocks = ["0.0.0.0/0"]\n'
            "  }\n"
            "}\n",
            note="HTTP and ICMP are not reported.",
        ),
    ],
    "terraform/public-database": [
        bad(
            "infra/rds.tf",
            'resource "aws_db_instance" "orders" {\n'
            '  identifier          = "orders"\n'
            '  engine              = "postgres"\n'
            '  instance_class      = "db.t4g.medium"\n'
            "  storage_encrypted   = true\n"
            "  publicly_accessible = true  # expect\n"
            "}\n",
        ),
        bad(
            "infra/warehouse.tf",
            'module "warehouse" {\n'
            '  source  = "terraform-aws-modules/redshift/aws"\n'
            '  version = "6.0.0"\n'
            "\n"
            '  cluster_identifier  = "analytics"\n'
            "  publicly_accessible = true  # expect\n"
            "}\n",
            note="A module argument of that name reaches the database too.",
        ),
        good(
            "infra/rds.tf",
            'resource "aws_db_instance" "orders" {\n'
            '  identifier          = "orders"\n'
            '  engine              = "postgres"\n'
            "  storage_encrypted   = true\n"
            "  publicly_accessible = false\n"
            "}\n",
        ),
        good(
            "infra/rds.tf",
            'resource "aws_db_instance" "orders" {\n'
            '  identifier          = "orders"\n'
            "  storage_encrypted   = true\n"
            "  publicly_accessible = var.publicly_accessible\n"
            "}\n"
            "\n"
            'variable "publicly_accessible" {\n'
            "  type    = bool\n"
            "  default = false\n"
            "}\n",
            note="A value from a variable is not judged.",
        ),
    ],
    "terraform/iam-wildcard": [
        bad(
            "infra/iam.tf",
            'resource "aws_iam_policy" "deployer" {\n'
            '  name = "deployer"\n'
            "  policy = jsonencode({\n"
            '    Version = "2012-10-17"\n'
            "    Statement = [{\n"
            '      Effect   = "Allow"  # expect\n'
            '      Action   = "*"\n'
            '      Resource = "*"\n'
            "    }]\n"
            "  })\n"
            "}\n",
            note="Administrator rights for the deploy role.",
        ),
        bad(
            "infra/policies.tf",
            'data "aws_iam_policy_document" "ci" {\n'
            "  statement {  # expect\n"
            '    actions   = ["*"]\n'
            '    resources = ["*"]\n'
            "  }\n"
            "}\n",
            note="Statements are Allow by default.",
        ),
        bad(
            "infra/legacy_iam.tf",
            'resource "aws_iam_role_policy" "worker" {\n'
            "  role   = aws_iam_role.worker.id\n"
            "  policy = <<EOF\n"
            "{\n"
            '  "Version": "2012-10-17",\n'
            '  "Statement": [\n'
            '    {"Effect": "Allow", "Action": ["*"], "Resource": "*"}  # expect\n'
            "  ]\n"
            "}\n"
            "EOF\n"
            "}\n",
            note="A JSON heredoc policy.",
        ),
        good(
            "infra/endpoint.tf",
            'data "aws_iam_policy_document" "endpoint" {\n'
            "  statement {\n"
            '    effect    = "Deny"\n'
            '    actions   = ["*"]\n'
            '    resources = ["*"]\n'
            "  }\n"
            "}\n",
            note="A Deny statement restricts access.",
        ),
        good(
            "infra/iam.tf",
            'resource "aws_iam_policy" "reader" {\n'
            "  policy = jsonencode({\n"
            '    Version = "2012-10-17"\n'
            "    Statement = [{\n"
            '      Effect   = "Allow"\n'
            '      Action   = ["s3:GetObject", "s3:ListBucket"]\n'
            '      Resource = "*"\n'
            "    }, {\n"
            '      Effect   = "Allow"\n'
            '      Action   = "s3:*"\n'
            '      Resource = [aws_s3_bucket.reports.arn, "${aws_s3_bucket.reports.arn}/*"]\n'
            "    }]\n"
            "  })\n"
            "}\n",
            note='Specific actions on "*", and a service wildcard on one bucket.',
        ),
    ],
    "terraform/unencrypted-storage": [
        bad(
            "infra/volumes.tf",
            'resource "aws_ebs_volume" "scratch" {\n'
            '  availability_zone = "eu-central-1a"\n'
            "  size              = 100\n"
            "  encrypted         = false  # expect\n"
            "}\n",
        ),
        bad(
            "infra/rds.tf",
            'resource "aws_db_instance" "orders" {  # expect\n'
            '  identifier     = "orders"\n'
            '  engine         = "postgres"\n'
            '  instance_class = "db.t4g.medium"\n'
            "}\n",
            note="The provider default for storage_encrypted is false.",
        ),
        bad(
            "infra/db.tf",
            'module "db" {\n'
            '  source  = "terraform-aws-modules/rds/aws"\n'
            '  version = "6.10.0"\n'
            "\n"
            '  identifier        = "orders"\n'
            "  storage_encrypted = false  # expect\n"
            "}\n",
        ),
        good(
            "infra/rds.tf",
            'resource "aws_db_instance" "orders" {\n'
            '  identifier        = "orders"\n'
            '  engine            = "postgres"\n'
            "  storage_encrypted = true\n"
            "  kms_key_id        = aws_kms_key.db.arn\n"
            "}\n",
        ),
        good(
            "infra/replica.tf",
            'resource "aws_db_instance" "orders_replica" {\n'
            '  identifier          = "orders-replica"\n'
            "  replicate_source_db = aws_db_instance.orders.identifier\n"
            "}\n"
            "\n"
            'resource "aws_ebs_volume" "restore" {\n'
            '  availability_zone = "eu-central-1a"\n'
            "  snapshot_id       = var.snapshot_id\n"
            "}\n",
            note="A replica and a restored volume inherit their source's encryption.",
        ),
    ],
    "terraform/unpinned-module": [
        bad(
            "infra/network.tf",
            'module "vpc" {\n'
            '  source  = "terraform-aws-modules/vpc/aws"\n'
            '  version = ">= 5.0"  # expect\n'
            "\n"
            '  name = "shop"\n'
            "}\n",
            note="The next major release is pulled on the next terraform init.",
        ),
        bad(
            "infra/eks.tf",
            'module "eks" {\n'
            '  source  = "terraform-aws-modules/eks/aws"\n'
            '  version = "~> 20"  # expect\n'
            "}\n",
            note="~> with one component allows every newer major version.",
        ),
        good(
            "infra/network.tf",
            'module "vpc" {\n'
            '  source  = "terraform-aws-modules/vpc/aws"\n'
            '  version = "~> 5.17"\n'
            "}\n"
            "\n"
            'module "eks" {\n'
            '  source  = "terraform-aws-modules/eks/aws"\n'
            '  version = "20.31.6"\n'
            "}\n",
            note="Bounded to 5.x, and an exact version.",
        ),
        good(
            "infra/local.tf",
            'module "alerts" {\n  source  = "./modules/alerts"\n  version = ">= 1.0"\n}\n',
            note="Local modules have no registry version (Terraform ignores it).",
        ),
    ],
}
