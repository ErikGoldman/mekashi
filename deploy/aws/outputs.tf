output "address" {
  description = "Point `host_name` to it with a CNAME record. Senders post to /v1/logs/<source ID> there."
  value       = aws_lb.receive.dns_name
}

output "settings" {
  description = "The environment variables for `aws-pipeline add-source`."
  value = {
    for name in ["AWS_REGION", "SIEM_BUCKET", "SIEM_TABLE", "SIEM_QUEUE_PREFIX", "SIEM_SECRET_PREFIX"] : name => local.environment[name]
  }
}
