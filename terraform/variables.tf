variable "region" {
  description = "AWS region (Lightsail must be available here)"
  type        = string
  default     = "eu-north-1"
}

variable "availability_zone" {
  description = "Availability zone for the instances"
  type        = string
  default     = "eu-north-1a"
}

variable "blueprint_id" {
  description = "Lightsail blueprint (OS image). List options: aws lightsail get-blueprints"
  type        = string
  default     = "amazon_linux_2023"
}

variable "bundle_id" {
  description = "Lightsail bundle (size). nano_2_0 is the cheapest. List: aws lightsail get-bundles"
  type        = string
  default     = "nano_3_0"
}

variable "office_cidr" {
  description = "A specific source CIDR used for the 'restricted admin access' case (SF2 -1)"
  type        = string
  default     = "203.0.113.10/32"
}
