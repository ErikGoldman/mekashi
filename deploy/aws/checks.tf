locals {
  checks = merge([
    for name, service in local.services : {
      for interval, jobs in service.checks : "${name}/${interval}" => {
        service  = name
        interval = interval
        command  = concat(["do"], flatten([for job in jobs : ["--job", job]]))
      }
    }
  ]...)
}

resource "aws_scheduler_schedule" "check" {
  for_each = local.checks

  name                = "${var.name}-${each.value.service}-${replace(each.value.interval, " ", "-")}"
  schedule_expression = "rate(${each.value.interval})"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_ecs_cluster.main.arn
    role_arn = aws_iam_role.scheduler.arn

    ecs_parameters {
      task_definition_arn = aws_ecs_task_definition.program[each.value.service].arn
      launch_type         = "FARGATE"

      network_configuration {
        subnets          = aws_subnet.public[*].id
        security_groups  = [aws_security_group.program[each.value.service].id]
        assign_public_ip = true
      }
    }

    input = jsonencode({
      containerOverrides = [{ name = each.value.service, command = each.value.command }]
    })
  }
}

data "aws_iam_policy_document" "only_scheduler" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["scheduler.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_iam_role" "scheduler" {
  name               = "${var.name}-scheduler"
  assume_role_policy = data.aws_iam_policy_document.only_scheduler.json
}

data "aws_iam_policy_document" "scheduler" {
  statement {
    sid       = "StartChecks"
    actions   = ["ecs:RunTask"]
    resources = distinct([for check in local.checks : aws_ecs_task_definition.program[check.service].arn])
  }

  statement {
    sid     = "GiveThemTheirRights"
    actions = ["iam:PassRole"]
    resources = concat(
      [aws_iam_role.start.arn],
      distinct([for check in local.checks : aws_iam_role.program[check.service].arn]),
    )

    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "scheduler" {
  name   = "needs"
  role   = aws_iam_role.scheduler.id
  policy = data.aws_iam_policy_document.scheduler.json
}
