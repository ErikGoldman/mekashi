locals {
  # Bucket names are shared by all accounts.
  bucket        = "${var.name}-${data.aws_caller_identity.current.account_id}-${var.region}"
  queue_prefix  = "${var.name}_"
  secret_prefix = "${var.name}/"
  # The name in `test_log.rs`.
  test_credential = "test-log-credential"
  # Tables with very many rows have parts, and each part has a service and queues of its own. The first part is that of the
  # services and queues without a number.
  last_part       = jsondecode(file("${path.module}/../../contracts/schemas/v1/tables.json"))["$defs"].PartNumber.maximum
  later_parts     = [for part in range(1, local.last_part + 1) : tostring(part)]
  queues_of_parts = { for name in ["parsed", "failures", "tidied"] : name => [for part in local.later_parts : "${name}_${part}"] }
  # The names in `Queues::new`.
  queues = toset(concat(flatten(values(local.queues_of_parts)), [
    "accepted", "parse", "parsed", "failures", "stats", "committed", "stored", "alerts", "signals", "signal_rows",
    "entity_rows", "group_reviews", "escalations", "case_history", "case_requests", "verdicts", "costs", "cost_rows",
    "tidy_tasks", "tidied", "search_tasks",
  ]))
  longest_retention_seconds = 14 * 24 * 60 * 60
}

resource "aws_s3_bucket" "data" {
  bucket        = local.bucket
  force_destroy = var.delete_data_on_destroy
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "data" {
  bucket = aws_s3_bucket.data.id

  rule {
    id     = "parts-of-files-that-were-never-finished"
    status = "Enabled"
    filter {}

    abort_incomplete_multipart_upload {
      days_after_initiation = 2
    }
  }

  # Copies of events for one search each.
  rule {
    id     = "files-for-a-short-time"
    status = "Enabled"

    filter {
      prefix = "tmp/"
    }

    expiration {
      days = 1
    }
  }
}

data "aws_iam_policy_document" "only_encrypted_connections" {
  statement {
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.data.arn, "${aws_s3_bucket.data.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "data" {
  bucket     = aws_s3_bucket.data.id
  policy     = data.aws_iam_policy_document.only_encrypted_connections.json
  depends_on = [aws_s3_bucket_public_access_block.data]
}

resource "aws_dynamodb_table" "records" {
  name                        = var.name
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "partition"
  range_key                   = "sort"
  deletion_protection_enabled = !var.delete_data_on_destroy

  attribute {
    name = "partition"
    type = "S"
  }

  attribute {
    name = "sort"
    type = "S"
  }

  ttl {
    attribute_name = "remove_at"
    enabled        = true
  }

  point_in_time_recovery {
    enabled = true
  }
}

# How many events the detector has seen of each group, and what it needs to know of them. In a table of its own, because people who make up names can fill it,
# and because nobody needs a backup of it.
resource "aws_dynamodb_table" "counts" {
  name                        = "${var.name}-counts"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "partition"
  range_key                   = "sort"
  deletion_protection_enabled = !var.delete_data_on_destroy

  attribute {
    name = "partition"
    type = "S"
  }

  attribute {
    name = "sort"
    type = "S"
  }

  ttl {
    attribute_name = "remove_at"
    enabled        = true
  }
}

resource "aws_sqs_queue" "dead_letters" {
  for_each = local.queues

  name                      = "${local.queue_prefix}${each.key}_dead"
  message_retention_seconds = local.longest_retention_seconds
}

resource "aws_sqs_queue" "work" {
  for_each = local.queues

  name                      = "${local.queue_prefix}${each.key}"
  message_retention_seconds = local.longest_retention_seconds

  # The program moves a message itself after enough failures. This is for one that kills the program each time.
  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.dead_letters[each.key].arn
    maxReceiveCount     = 100
  })
}

# The pipeline creates the tables in it.
resource "aws_glue_catalog_database" "tables" {
  name = "siem"
}

# `add-source` gives it a value, which is therefore never in the state of OpenTofu.
resource "aws_secretsmanager_secret" "test_credential" {
  name        = "${local.secret_prefix}${local.test_credential}"
  description = "With it, the system sends test logs to itself."
  # Nobody else needs it, and the next installation with this name must not wait for the name.
  recovery_window_in_days = 0
}
