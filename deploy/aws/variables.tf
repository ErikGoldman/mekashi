variable "name" {
  description = "Stands in the name of everything that is created. Lower-case letters, digits and hyphens."
  type        = string
  default     = "siem"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,20}$", var.name))
    error_message = "Use 2 to 21 lower-case letters, digits and hyphens, and begin with a letter."
  }
}

variable "region" {
  description = "An account can have one installation in each region, because the Glue database is always called `siem`."
  type        = string
}

variable "image" {
  description = "The container image in the registry of this account and region, with its digest."
  type        = string

  validation {
    condition     = strcontains(var.image, "@sha256:")
    error_message = "Name the image by its digest, so that everybody runs what was tested."
  }
}

variable "certificate_arn" {
  description = "The certificate for the address that senders use, in the same region."
  type        = string
}

variable "host_name" {
  description = "The name in the certificate, such as `logs.example.com`. The system sends test logs there too, so the name needs a CNAME record or an AAAA record, and not only an A record."
  type        = string
}

variable "allowed_senders" {
  description = "The addresses that may send logs. Each sender needs a credential too."
  type        = list(string)
}

variable "operator_emails" {
  description = "Who hears about dead letters, late work and late detection. AWS asks each address to confirm."
  type        = list(string)
}

variable "delete_data_on_destroy" {
  description = "Without it, `destroy` stops as long as there are logs."
  type        = bool
  default     = false
}

variable "dollars_per_processor_hour" {
  description = "What Fargate costs in this region. Budgets and the spending limit count with it."
  type        = number
  default     = 0.04048
}

variable "dollars_per_gigabyte_hour" {
  description = "What the memory of Fargate costs in this region."
  type        = number
  default     = 0.004445
}

variable "dollars_per_million_database_changes" {
  description = "What a million changes in DynamoDB cost in this region, paid per request. The running counts and the notes of the detector are such changes."
  type        = number
  default     = 0.625
}
