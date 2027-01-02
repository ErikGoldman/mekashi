locals {
  glue = "arn:aws:glue:${var.region}:${data.aws_caller_identity.current.account_id}"
}

data "aws_iam_policy_document" "only_containers" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

# Fetches the image and writes the logs. The programs cannot use it.
resource "aws_iam_role" "start" {
  name               = "${var.name}-start"
  assume_role_policy = data.aws_iam_policy_document.only_containers.json
}

data "aws_iam_policy_document" "start" {
  statement {
    sid       = "LogIn"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }

  statement {
    sid       = "FetchImage"
    actions   = ["ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
    resources = ["arn:aws:ecr:${var.region}:${data.aws_caller_identity.current.account_id}:repository/*"]
  }

  statement {
    sid       = "WriteLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = [for group in aws_cloudwatch_log_group.program : "${group.arn}:*"]
  }
}

resource "aws_iam_role_policy" "start" {
  name   = "needs"
  role   = aws_iam_role.start.id
  policy = data.aws_iam_policy_document.start.json
}

resource "aws_iam_role" "program" {
  for_each = local.services

  name               = "${var.name}-${each.key}"
  assume_role_policy = data.aws_iam_policy_document.only_containers.json
}

resource "aws_iam_role_policy" "program" {
  for_each = local.services

  name   = "needs"
  role   = aws_iam_role.program[each.key].id
  policy = data.aws_iam_policy_document.program[each.key].json
}

data "aws_iam_policy_document" "program" {
  for_each = local.services

  statement {
    sid       = "FindQueues"
    actions   = ["sqs:GetQueueUrl"]
    resources = ["arn:aws:sqs:${var.region}:${data.aws_caller_identity.current.account_id}:${local.queue_prefix}*"]
  }

  dynamic "statement" {
    for_each = length(each.value.takes) > 0 ? [1] : []

    content {
      sid       = "TakeWork"
      actions   = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility"]
      resources = [for queue in each.value.takes : aws_sqs_queue.work[queue].arn]
    }
  }

  dynamic "statement" {
    for_each = length(concat(each.value.sends, each.value.takes)) > 0 ? [1] : []

    content {
      sid     = "SendWork"
      actions = ["sqs:SendMessage"]
      resources = concat(
        [for queue in each.value.sends : aws_sqs_queue.work[queue].arn],
        [for queue in each.value.takes : aws_sqs_queue.dead_letters[queue].arn],
      )
    }
  }

  dynamic "statement" {
    for_each = each.key == "scale" ? [1] : []

    content {
      sid       = "CountWork"
      actions   = ["sqs:GetQueueAttributes"]
      resources = [for queue in aws_sqs_queue.work : queue.arn]
    }
  }

  dynamic "statement" {
    for_each = each.key == "scale" ? [1] : []

    content {
      sid     = "StartAndStopCopies"
      actions = ["ecs:DescribeServices", "ecs:UpdateService"]
      resources = [
        for name in keys(local.scaled_services) :
        "arn:aws:ecs:${var.region}:${data.aws_caller_identity.current.account_id}:service/${aws_ecs_cluster.main.name}/${name}"
      ]
    }
  }

  # Whoever faces the internet can only look up the sources and how far it is with them, whoever scales only what waits for a job
  # and what was spent, and whoever watches only how far all are.
  statement {
    sid = "Records"
    actions = lookup(
      {
        receive = ["dynamodb:GetItem"]
        scale   = ["dynamodb:GetItem", "dynamodb:Query"]
      },
      each.key,
      ["dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:PutItem"],
    )
    resources = [aws_dynamodb_table.records.arn]

    dynamic "condition" {
      for_each = [
        for partitions in lookup({
          receive = [["source", "newest_received"]]
          scale   = [["review_request", "waiting_case", "unread_logs", "spending_limit", "spent", "open_parts"]]
          watch   = [["newest_received", "newest_bundled", "newest_detected", "test_log"]]
        }, each.key, []) : partitions
      ]

      content {
        test     = "ForAllValues:StringEquals"
        variable = "dynamodb:LeadingKeys"
        values   = condition.value
      }
    }
  }

  dynamic "statement" {
    for_each = [
      for partitions in lookup({ receive = [["newest_received"]], scale = [["open_parts"]] }, each.key, []) : partitions
    ]

    content {
      sid       = "ChangeOwnRecords"
      actions   = ["dynamodb:PutItem"]
      resources = [aws_dynamodb_table.records.arn]

      condition {
        test     = "ForAllValues:StringEquals"
        variable = "dynamodb:LeadingKeys"
        values   = statement.value
      }
    }
  }

  dynamic "statement" {
    for_each = each.key == "detect" ? [1] : []

    content {
      sid       = "Count"
      actions   = ["dynamodb:UpdateItem", "dynamodb:PutItem", "dynamodb:Query"]
      resources = [aws_dynamodb_table.counts.arn]
    }
  }

  # Without it, S3 says that a missing file is forbidden.
  dynamic "statement" {
    for_each = length(each.value.reads) > 0 || each.value.tables != "none" ? [1] : []

    content {
      sid       = "ListFiles"
      actions   = ["s3:ListBucket"]
      resources = [aws_s3_bucket.data.arn]
    }
  }

  dynamic "statement" {
    for_each = {
      for action, folders in {
        "s3:GetObject"    = concat(each.value.reads, each.value.tables == "none" ? [] : ["tables"])
        "s3:PutObject"    = concat(each.value.writes, each.value.tables == "write" ? ["tables"] : [])
        "s3:DeleteObject" = concat(each.value.deletes, each.value.tables == "write" ? ["tables"] : [])
      } : action => folders if length(folders) > 0
    }

    content {
      actions   = [statement.key]
      resources = [for folder in statement.value : "${aws_s3_bucket.data.arn}/${folder}/*"]

      # No file ever changes, so nobody may replace one.
      dynamic "condition" {
        for_each = statement.key == "s3:PutObject" ? [1] : []

        content {
          test     = "Null"
          variable = "s3:if-none-match"
          values   = ["false"]
        }
      }
    }
  }

  dynamic "statement" {
    for_each = each.value.tables == "none" ? [] : [1]

    content {
      sid = "Tables"
      actions = concat(
        ["glue:GetTable"],
        each.value.tables == "write" ? ["glue:CreateTable", "glue:UpdateTable"] : [],
      )
      resources = [
        "${local.glue}:catalog",
        "${local.glue}:database/${aws_glue_catalog_database.tables.name}",
        "${local.glue}:table/${aws_glue_catalog_database.tables.name}/*",
      ]
    }
  }

  dynamic "statement" {
    for_each = length(each.value.secrets) > 0 ? [1] : []

    content {
      sid     = "Secrets"
      actions = ["secretsmanager:GetSecretValue"]
      resources = [
        for beginning in each.value.secrets :
        "arn:aws:secretsmanager:${var.region}:${data.aws_caller_identity.current.account_id}:secret:${var.name}/${beginning}*"
      ]
    }
  }
}
