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

resource "aws_cloudwatch_dashboard" "main" {
  dashboard_name = var.name

  dashboard_body = jsonencode({
    widgets = concat(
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
