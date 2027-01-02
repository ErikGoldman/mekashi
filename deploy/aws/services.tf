locals {
  receive_port = 8080

  # As many as one service of ECS can have.
  many = 5000

  # Where those who have rows put the files of the tables. Only whoever changes the tables can make them visible.
  finished_files = ["tables/siem/events*/data", "tables/siem/parse_failures*/data"]

  # Each service has an identity of its own. Stages and jobs share a service if they need nearly the same rights.
  # `takes` and `sends` are queues, `reads`, `writes` and `deletes` are folders in the bucket, and `secrets` are the
  # beginnings of names. `tables` is `none`, `read` or `write`.
  # `jobs` run as long as the service does, because they follow its work. `checks` run by the clock, each in a short run of
  # its own with the rights of the service, by how often that happens. So they need no service that is always there.
  # `most` is how many copies a service can have if there is much work. Without work it has none. A service without `most` always has
  # `count` copies. What the others cost while they run counts for the `budget`.
  services = merge(local.services_of_parts, {
    # Faces the internet.
    receive = {
      stages = [], jobs = [], checks = {}, count = 2, most = null, cpu = 256, memory = 1024
      takes  = [], sends = ["accepted"]
      reads  = [], writes = ["inbox"], deletes = [], tables = "none", secrets = []
    }
    collect = {
      budget = "ingest"
      stages = ["batcher", "record-marker"], jobs = []
      checks = {
        "10 minutes" = ["send-own-logs"]
        "1 hour"     = ["sweep-raw-files", "sweep-inbox"]
      }
      most  = local.many, cpu = 1024, memory = 2048
      takes = ["accepted", "stored"], sends = ["accepted", "parse", "stats"]
      reads = ["inbox", "raw"], writes = ["inbox", "raw"], deletes = ["inbox", "raw"], tables = "none", secrets = []
    }
    # Runs parsers that an AI wrote.
    parse = {
      budget = "parse"
      stages = ["parse-worker"], jobs = [], checks = {}, most = local.many, cpu = 1024, memory = 4096
      takes  = ["parse"], sends = concat(["parsed", "stats"], local.queues_of_parts["parsed"])
      reads  = ["raw"], writes = local.finished_files, deletes = [], tables = "none", secrets = []
    }
    # The only one that changes the first part of the tables, and those without parts.
    store = {
      budget = "store"
      stages = [
        "event-committer", "failure-committer", "signal-committer", "entity-committer", "review-committer",
        "case-committer", "cost-committer", "stat-committer", "tidy-committer",
      ]
      jobs   = ["tidy-tables"]
      checks = { "1 hour" = ["list-outdated-copies"], "1 day" = ["sweep-replaced-files", "sweep-tables"] }
      # A table can have only one commit at a time.
      most  = 1, cpu = 2048, memory = 4096
      takes = ["parsed", "failures", "signal_rows", "entity_rows", "group_reviews", "case_history", "cost_rows", "stats", "tidied"]
      sends = ["committed", "stored", "failures", "tidy_tasks", "tidied"]
      reads = [], writes = [], deletes = [], tables = "write", secrets = []
    }
    # Writes merged files and the index for the one that changes the tables. Before that, nobody sees them.
    tidy = {
      budget = "store"
      stages = ["tidy-worker"], jobs = [], checks = {}, most = local.many, cpu = 1024, memory = 4096
      takes  = ["tidy_tasks"], sends = concat(["tidied"], local.queues_of_parts["tidied"])
      reads  = ["tables"], writes = ["tables/siem/*/data"], deletes = [], tables = "none", secrets = []
    }
    detect = {
      budget = "detect"
      stages = ["detector"], jobs = []
      checks = {
        "10 minutes" = ["check-silence", "check-volumes", "apply-settings"]
        "1 hour"     = ["check-lateness"]
        "1 day"      = ["find-slow-attacks"]
      }
      most  = local.many, cpu = 1024, memory = 4096
      takes = ["committed"], sends = ["alerts", "signals", "signal_rows", "entity_rows", "stats", "costs"]
      reads = [], writes = [], deletes = [], tables = "read", secrets = []
    }
    decide = {
      budget = "score"
      stages = ["scorer", "case-opener", "case-intake", "verdict-recorder", "cost-counter"], jobs = [], checks = {}
      most   = local.many, cpu = 256, memory = 1024
      takes  = ["signals", "escalations", "case_requests", "verdicts", "costs"]
      sends  = ["group_reviews", "case_history", "case_requests", "stats", "alerts", "cost_rows"]
      reads  = [], writes = [], deletes = [], tables = "none", secrets = []
    }
    # Asks AI models.
    think = {
      budget = "investigate"
      stages = [], jobs = ["review-groups", "investigate", "repair-parsers"], checks = {}
      most   = 1, cpu = 1024, memory = 4096
      takes  = [], sends = ["group_reviews", "escalations", "case_history", "alerts", "costs", "parse", "search_tasks"]
      reads  = ["raw", "reports", "tmp/searches"], writes = ["reports"], deletes = [], tables = "read", secrets = ["model-"]
    }
    # Each copy does a part of a search that is too large for one process.
    search = {
      budget = "investigate"
      stages = ["searcher"], jobs = [], checks = {}, most = local.many, cpu = 1024, memory = 4096
      takes  = ["search_tasks"], sends = []
      reads  = ["tables"], writes = ["tmp/searches"], deletes = [], tables = "none", secrets = []
    }
    # Posts to addresses that people chose.
    alert = {
      budget = "console"
      stages = ["alert-sender"], jobs = [], checks = {}, most = local.many, cpu = 256, memory = 512
      takes  = ["alerts"], sends = []
      reads  = [], writes = [], deletes = [], tables = "none", secrets = ["alert-channel-"]
    }
    # Starts and stops copies of the others.
    scale = {
      stages = [], jobs = [], checks = {}, count = 1, most = null, cpu = 256, memory = 512
      takes  = [], sends = ["costs"]
      reads  = [], writes = [], deletes = [], tables = "none", secrets = []
    }
    # Sends the test logs, and asks whether the endpoint is there. So it is there even if all others rest.
    watch = {
      stages = [], jobs = [], checks = {}, count = 1, most = null, cpu = 256, memory = 512
      takes  = [], sends = []
      reads  = [], writes = [], deletes = [], tables = "none", secrets = [local.test_credential]
    }
  })

  # Each does for a later part of the tables what `store` does for the first one. They only run while there is so much work
  # that `scale` opened their parts.
  services_of_parts = {
    for part in local.later_parts : "store-${part}" => {
      budget = "store"
      stages = ["event-committer-${part}", "failure-committer-${part}", "tidy-committer-${part}"]
      jobs   = ["tidy-tables-${part}"], checks = {}
      most   = 1, cpu = 2048, memory = 4096
      takes  = ["parsed_${part}", "failures_${part}", "tidied_${part}"]
      sends  = ["committed", "stored", "failures_${part}", "tidy_tasks", "tidied_${part}"]
      reads  = [], writes = [], deletes = [], tables = "write", secrets = []
    }
  }

  commands = {
    for name, service in local.services : name => service.most == null ? [name] : concat(
      ["run"],
      flatten([for stage in service.stages : ["--stage", stage]]),
      flatten([for job in service.jobs : ["--job", job]]),
    )
  }

  scaled_services = {
    for name, service in local.services : name => {
      stages = service.stages
      jobs   = service.jobs
      most   = service.most
      budget = service.budget
      microusd_per_hour = ceil(1000000 * (
        service.cpu / 1024 * var.dollars_per_processor_hour + service.memory / 1024 * var.dollars_per_gigabyte_hour
      ))
    } if service.most != null
  }

  environment = {
    AWS_REGION                       = var.region
    SIEM_BUCKET                      = aws_s3_bucket.data.id
    SIEM_TABLE                       = aws_dynamodb_table.records.name
    SIEM_COUNTS_TABLE                = aws_dynamodb_table.counts.name
    SIEM_QUEUE_PREFIX                = local.queue_prefix
    SIEM_MICROUSD_PER_MILLION_COUNTS = tostring(ceil(1000000 * var.dollars_per_million_database_changes))
    SIEM_SECRET_PREFIX               = local.secret_prefix
    SIEM_ADDRESS                     = "https://${var.host_name}"
    SIEM_LISTEN                      = "0.0.0.0:${local.receive_port}"
  }

  environment_of = {
    for name in keys(local.services) : name => merge(local.environment, name != "scale" ? {} : {
      SIEM_CLUSTER         = aws_ecs_cluster.main.name
      SIEM_SCALED_SERVICES = jsonencode(local.scaled_services)
    })
  }
}

resource "aws_ecs_cluster" "main" {
  name = var.name
}

resource "aws_cloudwatch_log_group" "program" {
  for_each = local.services

  name = "/${var.name}/${each.key}"
  # Operators look back in it when they hear of an alarm.
  retention_in_days = 365
}

resource "aws_ecs_task_definition" "program" {
  for_each = local.services

  family                   = "${var.name}-${each.key}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = each.value.cpu
  memory                   = each.value.memory
  execution_role_arn       = aws_iam_role.start.arn
  task_role_arn            = aws_iam_role.program[each.key].arn

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }

  container_definitions = jsonencode([{
    name      = each.key
    image     = var.image
    essential = true
    # The most that Fargate allows. A program finishes the work that it has begun.
    stopTimeout  = 120
    command      = local.commands[each.key]
    environment  = [for name, value in local.environment_of[each.key] : { name = name, value = value }]
    portMappings = each.key == "receive" ? [{ containerPort = local.receive_port, protocol = "tcp" }] : []

    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.program[each.key].name
        awslogs-region        = var.region
        awslogs-stream-prefix = "program"
      }
    }
  }])
}

resource "aws_ecs_service" "program" {
  for_each = local.services

  name            = each.key
  cluster         = aws_ecs_cluster.main.id
  task_definition = aws_ecs_task_definition.program[each.key].arn
  # Only for the start. `scale` changes it afterwards.
  desired_count = lookup(each.value, "count", 0)
  launch_type   = "FARGATE"

  # A job must not run twice at once, because it could pay twice for a model. Work waits in the queues meanwhile.
  deployment_minimum_healthy_percent = each.key == "receive" ? 100 : 0
  deployment_maximum_percent         = each.key == "receive" ? 200 : 100

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  network_configuration {
    subnets          = aws_subnet.public[*].id
    security_groups  = [aws_security_group.program[each.key].id]
    assign_public_ip = true
  }

  dynamic "load_balancer" {
    for_each = each.key == "receive" ? [aws_lb_target_group.receive.arn] : []

    content {
      target_group_arn = load_balancer.value
      container_name   = each.key
      container_port   = local.receive_port
    }
  }

  lifecycle {
    ignore_changes = [desired_count]
  }

  depends_on = [aws_lb_listener.https, aws_iam_role_policy.start, aws_iam_role_policy.program]
}
