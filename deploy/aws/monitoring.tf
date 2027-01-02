locals {
  # What somebody should look at, by what SQS calls it. Work can wait for some minutes after a failure.
  alarms = {
    dead_letters = { queues = aws_sqs_queue.dead_letters, metric = "ApproximateNumberOfMessagesVisible", limit = 0 }
    late_work    = { queues = aws_sqs_queue.work, metric = "ApproximateAgeOfOldestMessage", limit = 60 * 60 }
    # Until then, nobody hears of an attack.
    late_detection = {
      queues = { for name in ["committed"] : name => aws_sqs_queue.work[name] }
      metric = "ApproximateAgeOfOldestMessage", limit = 10 * 60
    }
  }
  alarms_of_queues = merge([
    for reason, alarm in local.alarms : {
      for name, queue in alarm.queues : "${reason}/${name}" => {
        queue  = queue.name
        metric = alarm.metric
        limit  = alarm.limit
      }
    }
  ]...)

  # Operators have to look at each line of a program that has this. Users of the system see none of them.
  alarm_text = "alarm: "
  # The name of a metric is the one of the program.
  program_alarms = "${var.name}/alarms"

  # `watch` writes one line of JSON a minute, and each of these makes a metric of it.
  test_metrics = {
    delay    = { pattern = "{ $.delay_seconds >= 0 }", value = "$.delay_seconds" }
    entrance = { pattern = "{ $.is_entrance_open IS TRUE }", value = "1" }
  }
  test_namespace = "${var.name}/test_logs"

  charts = [
    { title = "Seconds that detection is behind", queues = [aws_sqs_queue.work["committed"]], metric = "ApproximateAgeOfOldestMessage" },
    { title = "Messages that wait", queues = aws_sqs_queue.work, metric = "ApproximateNumberOfMessagesVisible" },
    { title = "Seconds that the oldest message waits", queues = aws_sqs_queue.work, metric = "ApproximateAgeOfOldestMessage" },
    { title = "Dead letters", queues = aws_sqs_queue.dead_letters, metric = "ApproximateNumberOfMessagesVisible" },
  ]
}

# For those who run the system. Nothing here is shown to its users, because they cannot repair it.
resource "aws_sns_topic" "operators" {
  name = "${var.name}-operators"
}

resource "aws_sns_topic_subscription" "operators" {
  for_each = toset(var.operator_emails)

  topic_arn = aws_sns_topic.operators.arn
  protocol  = "email"
  endpoint  = each.key
}

resource "aws_cloudwatch_metric_alarm" "queue" {
  for_each = local.alarms_of_queues

  alarm_name          = "${var.name}/${each.key}"
  namespace           = "AWS/SQS"
  metric_name         = each.value.metric
  dimensions          = { QueueName = each.value.queue }
  statistic           = "Maximum"
  comparison_operator = "GreaterThanThreshold"
  threshold           = each.value.limit
  period              = 300
  evaluation_periods  = 1
  # A queue without work reports nothing.
  treat_missing_data = "notBreaching"
  alarm_actions      = [aws_sns_topic.operators.arn]
}

resource "aws_cloudwatch_log_metric_filter" "program" {
  for_each = local.services

  name           = "alarms"
  log_group_name = aws_cloudwatch_log_group.program[each.key].name
  pattern        = jsonencode(local.alarm_text)

  metric_transformation {
    namespace = local.program_alarms
    name      = each.key
    value     = "1"
  }
}

# One for each program, so that operators also hear of the second while the first still fails.
resource "aws_cloudwatch_metric_alarm" "program" {
  for_each = local.services

  alarm_name          = "${var.name}/program_alarm/${each.key}"
  alarm_description   = "The program wrote an alarm. The dashboard ${var.name} shows the text."
  namespace           = local.program_alarms
  metric_name         = each.key
  statistic           = "Sum"
  comparison_operator = "GreaterThanThreshold"
  threshold           = 0
  period              = 300
  evaluation_periods  = 1
  # A program without an alarm reports nothing.
  treat_missing_data = "notBreaching"
  alarm_actions      = [aws_sns_topic.operators.arn]
}

resource "aws_cloudwatch_log_metric_filter" "test" {
  for_each = local.test_metrics

  name           = each.key
  log_group_name = aws_cloudwatch_log_group.program["watch"].name
  pattern        = each.value.pattern

  metric_transformation {
    namespace = local.test_namespace
    name      = each.key
    value     = each.value.value
  }
}

resource "aws_cloudwatch_metric_alarm" "test_delay" {
  alarm_name          = "${var.name}/test_logs/delay"
  alarm_description   = "A log takes more than 10 minutes from the endpoint to the detector. The ages of the queues on the dashboard ${var.name} show where it waits."
  namespace           = local.test_namespace
  metric_name         = aws_cloudwatch_log_metric_filter.test["delay"].metric_transformation[0].name
  statistic           = "Maximum"
  comparison_operator = "GreaterThanThreshold"
  threshold           = 10 * 60
  period              = 60
  evaluation_periods  = 1
  # While nobody sends logs, there is no test log either.
  treat_missing_data = "notBreaching"
  alarm_actions      = [aws_sns_topic.operators.arn]
}

# A single failure is none. It also rings if `watch` itself is gone.
resource "aws_cloudwatch_metric_alarm" "test_entrance" {
  alarm_name          = "${var.name}/test_logs/entrance"
  alarm_description   = "For 5 minutes, no test reached the system at https://${var.host_name}. Until it does, nobody is called silent."
  namespace           = local.test_namespace
  metric_name         = aws_cloudwatch_log_metric_filter.test["entrance"].metric_transformation[0].name
  statistic           = "Sum"
  comparison_operator = "LessThanThreshold"
  threshold           = 1
  period              = 60
  evaluation_periods  = 5
  treat_missing_data  = "breaching"
  alarm_actions       = [aws_sns_topic.operators.arn]
}

resource "aws_cloudwatch_dashboard" "main" {
  dashboard_name = var.name

  dashboard_body = jsonencode({
    widgets = concat(
      [
        {
          type   = "log"
          width  = 24
          height = 7
          properties = {
            title  = "Alarms of the programs"
            region = var.region
            view   = "table"
            query = join(" | ", concat(
              [for group in aws_cloudwatch_log_group.program : "SOURCE '${group.name}'"],
              ["fields @timestamp, @log, @message", "filter @message like ${jsonencode(local.alarm_text)}", "sort @timestamp desc", "limit 100"],
            ))
          }
        },
        {
          type   = "metric"
          width  = 24
          height = 7
          properties = {
            title   = "Number of alarms of each program"
            region  = var.region
            stat    = "Sum"
            period  = 300
            metrics = [for name in keys(local.services) : [local.program_alarms, name]]
          }
        },
      ],
      [
        {
          type   = "metric"
          width  = 12
          height = 7
          properties = {
            title   = "Seconds that a test log takes to detection"
            region  = var.region
            stat    = "Maximum"
            period  = 60
            metrics = [[local.test_namespace, "delay"]]
          }
        },
      ],
      [
        for chart in local.charts : {
          type   = "metric"
          width  = 12
          height = 7
          properties = {
            title   = chart.title
            region  = var.region
            stat    = "Maximum"
            period  = 60
            metrics = [for queue in chart.queues : ["AWS/SQS", chart.metric, "QueueName", queue.name]]
          }
        }
      ],
      [
        for metric in ["CPUUtilization", "MemoryUtilization"] : {
          type   = "metric"
          width  = 12
          height = 7
          properties = {
            title  = "${metric} of each service"
            region = var.region
            stat   = "Average"
            period = 60
            metrics = [
              for name in keys(local.services) :
              ["AWS/ECS", metric, "ClusterName", aws_ecs_cluster.main.name, "ServiceName", name]
            ]
          }
        }
      ],
    )
  })
}
