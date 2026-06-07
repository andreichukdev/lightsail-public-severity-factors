output "instance_public_ips" {
  description = "Public IPs of the created instances"
  value = {
    "crit-ssh-prod"   = aws_lightsail_instance.crit_ssh_prod.public_ip_address
    "web-prod"        = aws_lightsail_instance.web_prod.public_ip_address
    "scoped-ssh-dev"  = aws_lightsail_instance.scoped_ssh_dev.public_ip_address
    "stopped-web-dev" = aws_lightsail_instance.stopped_web_dev.public_ip_address
  }
}

# Pipe straight into the validator:
#   terraform output -raw validator_input > ../validator/sample_input.json
output "validator_input" {
  description = "JSON the validator consumes in real mode"
  value = jsonencode([
    { region = var.region, instance_name = aws_lightsail_instance.crit_ssh_prod.name },
    { region = var.region, instance_name = aws_lightsail_instance.web_prod.name },
    { region = var.region, instance_name = aws_lightsail_instance.scoped_ssh_dev.name },
    { region = var.region, instance_name = aws_lightsail_instance.stopped_web_dev.name },
  ])
}
