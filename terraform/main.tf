terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.region
}

# ---------------------------------------------------------------------------
# Each instance is a deliberate test case for the Severity Factors.
# Expected final severity (base HIGH) is noted per instance.
# `aws_lightsail_instance_public_ports` REPLACES the public ports with exactly
# what is declared, so the exposure surface is fully controlled.
# ---------------------------------------------------------------------------

# 1) CRITICAL: running, SSH 22 open to the world (v4+v6), prod tag.
#    SF1 +1 (admin) , SF2 +1 (world) , SF4 +1 (prod)  [+ SF5 if old]
resource "aws_lightsail_instance" "crit_ssh_prod" {
  name              = "crit-ssh-prod"
  availability_zone = var.availability_zone
  blueprint_id      = var.blueprint_id
  bundle_id         = var.bundle_id
  ip_address_type   = "dualstack" # so the IPv6 ::/0 rule is meaningful
  tags              = { env = "prod" }
}

resource "aws_lightsail_instance_public_ports" "crit_ssh_prod" {
  instance_name = aws_lightsail_instance.crit_ssh_prod.name

  port_info {
    protocol   = "tcp"
    from_port  = 22
    to_port    = 22
    cidrs      = ["0.0.0.0/0"]
    ipv6_cidrs = ["::/0"]
  }
  port_info {
    protocol  = "tcp"
    from_port = 443
    to_port   = 443
    cidrs     = ["0.0.0.0/0"]
  }
}

# 2) HIGH: running, only web ports (80/443) to the world, prod tag.
#    SF1 -1 (web only) , SF4 +1 (prod) -> net 0 -> stays HIGH (web-server paradox fix)
resource "aws_lightsail_instance" "web_prod" {
  name              = "web-prod"
  availability_zone = var.availability_zone
  blueprint_id      = var.blueprint_id
  bundle_id         = var.bundle_id
  tags              = { env = "prod" }
}

resource "aws_lightsail_instance_public_ports" "web_prod" {
  instance_name = aws_lightsail_instance.web_prod.name

  port_info {
    protocol  = "tcp"
    from_port = 80
    to_port   = 80
    cidrs     = ["0.0.0.0/0"]
  }
  port_info {
    protocol  = "tcp"
    from_port = 443
    to_port   = 443
    cidrs     = ["0.0.0.0/0"]
  }
}

# 3) MEDIUM: running, SSH restricted to office CIDR, 443 to world, dev tag.
#    SF1 +1 (admin) , SF2 -1 (restricted) , SF4 -1 (dev) -> net -1 -> MEDIUM
resource "aws_lightsail_instance" "scoped_ssh_dev" {
  name              = "scoped-ssh-dev"
  availability_zone = var.availability_zone
  blueprint_id      = var.blueprint_id
  bundle_id         = var.bundle_id
  tags              = { env = "dev" }
}

resource "aws_lightsail_instance_public_ports" "scoped_ssh_dev" {
  instance_name = aws_lightsail_instance.scoped_ssh_dev.name

  port_info {
    protocol  = "tcp"
    from_port = 22
    to_port   = 22
    cidrs     = [var.office_cidr] # restricted admin access
  }
  port_info {
    protocol  = "tcp"
    from_port = 443
    to_port   = 443
    cidrs     = ["0.0.0.0/0"]
  }
}

# 4) LOW: STOPPED (see README for the stop command), web only, dev tag.
#    SF3 -2 (stopped) , SF1 -1 (web) , SF4 -1 (dev) -> net -4 -> floored to LOW
resource "aws_lightsail_instance" "stopped_web_dev" {
  name              = "stopped-web-dev"
  availability_zone = var.availability_zone
  blueprint_id      = var.blueprint_id
  bundle_id         = var.bundle_id
  tags              = { env = "dev" }
}

resource "aws_lightsail_instance_public_ports" "stopped_web_dev" {
  instance_name = aws_lightsail_instance.stopped_web_dev.name

  port_info {
    protocol  = "tcp"
    from_port = 443
    to_port   = 443
    cidrs     = ["0.0.0.0/0"]
  }
}
