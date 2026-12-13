# Laboratório do CSPM: recursos com falhas de configuração DE PROPÓSITO, para provar as
# checagens numa conta real. Tudo aqui é gratuito e inerte:
# - nenhum usuário recebe senha ou chave de acesso;
# - o bucket não fica público de verdade (o bloqueio de acesso público da CONTA continua ligado);
# - o security group não está anexado a nenhuma máquina.
# Use só numa conta de laboratório e destrua no fim: terraform destroy.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

variable "profile" {
  description = "Perfil do AWS CLI com permissão de escrita (não use o perfil só leitura do scanner)"
  type        = string
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "conta_externa" {
  description = "ID de OUTRA conta AWS que exista (ex.: uma segunda conta sua). A IAM recusa contas inexistentes. Vazio = a role cspm-lab-terceiro não é criada."
  type        = string
  default     = ""
  validation {
    condition     = var.conta_externa == "" || can(regex("^[0-9]{12}$", var.conta_externa))
    error_message = "Use o ID de 12 dígitos de uma conta AWS que exista, ou deixe vazio."
  }
}

provider "aws" {
  profile = var.profile
  region  = var.region
  default_tags {
    tags = { Projeto = "cspm-lab", Proposito = "falhas-de-proposito" }
  }
}

data "aws_caller_identity" "me" {}

data "aws_vpc" "default" {
  default = true
}

locals {
  prefix = "cspm-lab-${data.aws_caller_identity.me.account_id}"
}

# ── EC2: SSH aberto para a internet (e um SG correto para comparação) ──
resource "aws_security_group" "ssh_aberto" {
  name        = "cspm-lab-ssh-aberto"
  description = "FALHA DE PROPOSITO: SSH aberto para 0.0.0.0/0 e ::/0"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    from_port        = 22
    to_port          = 22
    protocol         = "tcp"
    cidr_blocks      = ["0.0.0.0/0"]
    ipv6_cidr_blocks = ["::/0"]
  }
}

resource "aws_security_group" "https_ok" {
  name        = "cspm-lab-https-ok"
  description = "CORRETO: so HTTPS"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ── S3: bucket sem bloqueio próprio, sem versionamento, sem HTTPS obrigatório e sem logs ──
resource "aws_s3_bucket" "fraco" {
  bucket        = "${local.prefix}-fraco"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "fraco" {
  bucket                  = aws_s3_bucket.fraco.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# ── S3: bucket correto, para comparação ──
resource "aws_s3_bucket" "correto" {
  bucket        = "${local.prefix}-correto"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "correto" {
  bucket                  = aws_s3_bucket.correto.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "correto" {
  bucket = aws_s3_bucket.correto.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_policy" "correto_https" {
  bucket     = aws_s3_bucket.correto.id
  depends_on = [aws_s3_bucket_public_access_block.correto]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "SoHTTPS"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.correto.arn, "${aws_s3_bucket.correto.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

# ── IAM: usuário INERTE (sem senha e sem chave) com permissões demais ──
resource "aws_iam_user" "inerte" {
  name = "cspm-lab-inerte"
}

resource "aws_iam_user_policy" "inline_tudo" {
  name = "cspm-lab-inline-tudo"
  user = aws_iam_user.inerte.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

resource "aws_iam_user_policy_attachment" "admin_direto" {
  user       = aws_iam_user.inerte.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_iam_policy" "tudo" {
  name = "cspm-lab-tudo"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

resource "aws_iam_user_policy_attachment" "tudo" {
  user       = aws_iam_user.inerte.name
  policy_arn = aws_iam_policy.tudo.arn
}

# ── IAM: role que confia em OUTRA conta sem ExternalId (sem nenhuma permissão) ──
# Só é criada com -var conta_externa=<ID>: a IAM valida o principal e recusa contas que
# não existem (MalformedPolicyDocument: Invalid principal), então não dá para usar um ID fictício.
resource "aws_iam_role" "terceiro" {
  count = var.conta_externa == "" ? 0 : 1
  name  = "cspm-lab-terceiro"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${var.conta_externa}:root" }
      Action    = "sts:AssumeRole"
    }]
  })
}

output "bucket_fraco" { value = aws_s3_bucket.fraco.bucket }
output "bucket_correto" { value = aws_s3_bucket.correto.bucket }
