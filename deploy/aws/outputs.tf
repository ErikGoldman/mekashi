output "address" {
  description = "Point the name in the certificate to it. Senders post to /v1/logs/<source ID> there."
  value       = aws_lb.receive.dns_name
}

output "settings" {
  description = "The environment variables for `aws-pipeline add-source`."
  value = {
    for name in ["AWS_REGION", "SIEM_BUCKET", "SIEM_TABLE", "SIEM_QUEUE_PREFIX"] : name => local.environment[name]
  }
}
