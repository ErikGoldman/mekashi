locals {
  receive_port = 8080

  # Each service has an identity of its own. Stages and jobs share a service if they need nearly the same rights.
  # `takes` and `sends` are queues, `reads`, `writes` and `deletes` are folders in the bucket, and `secrets` are the
  # beginnings of names. `tables` is `none`, `read` or `write`.
  services = {
    # Faces the internet.
    receive = {
      stages = [], jobs = [], count = 2, cpu = 256, memory = 512
      takes  = [], sends = ["accepted"]
      reads  = [], writes = ["inbox"], deletes = [], tables = "none", secrets = []
    }
    collect = {
      stages = ["batcher", "record-marker"], jobs = ["sweep-raw-files", "sweep-inbox"]
      count  = 1, cpu = 512, memory = 2048
      takes  = ["accepted", "stored"], sends = ["parse", "stats"]
      reads  = ["inbox", "raw"], writes = ["raw"], deletes = ["inbox", "raw"], tables = "none", secrets = []
    }
    # Runs parsers that an AI wrote.
    parse = {
      stages = ["parse-worker"], jobs = [], count = 1, cpu = 1024, memory = 4096
      takes  = ["parse"], sends = ["parsed", "stats"]
      reads  = ["raw"], writes = ["staged"], deletes = [], tables = "none", secrets = []
    }
    # The only one that changes the tables.
    store = {
      stages = [
        "event-committer", "failure-committer", "signal-committer", "entity-committer", "review-committer",
        "case-committer", "cost-committer", "stat-committer",
      ]
      jobs  = ["tidy-tables", "list-outdated-copies"], count = 1, cpu = 1024, memory = 4096
      takes = ["parsed", "failures", "signal_rows", "entity_rows", "group_reviews", "case_history", "cost_rows", "stats"]
      sends = ["committed", "stored", "failures"]
      reads = ["staged"], writes = [], deletes = [], tables = "write", secrets = []
    }
    detect = {
      stages = ["detector"], jobs = ["check-silence", "check-volumes", "check-lateness", "find-slow-attacks"]
      count  = 1, cpu = 1024, memory = 4096
      takes  = ["committed"], sends = ["alerts", "signals", "signal_rows", "entity_rows", "stats"]
      reads  = [], writes = [], deletes = [], tables = "read", secrets = []
    }
    decide = {
      stages = ["scorer", "case-opener", "case-intake", "verdict-recorder", "cost-counter"], jobs = []
      count  = 1, cpu = 256, memory = 1024
      takes  = ["signals", "escalations", "case_requests", "verdicts", "costs"]
      sends  = ["group_reviews", "case_history", "case_requests", "stats", "alerts", "cost_rows"]
      reads  = [], writes = [], deletes = [], tables = "none", secrets = []
    }
    # Asks AI models.
    think = {
      stages = [], jobs = ["review-groups", "investigate", "repair-parsers"]
      count  = 1, cpu = 1024, memory = 4096
      takes  = [], sends = ["group_reviews", "escalations", "case_history", "alerts", "costs", "parse"]
      reads  = ["raw", "reports"], writes = ["reports"], deletes = [], tables = "read", secrets = ["model-"]
    }
    # Posts to addresses that people chose.
    alert = {
      stages = ["alert-sender"], jobs = [], count = 1, cpu = 256, memory = 512
      takes  = ["alerts"], sends = []
      reads  = [], writes = [], deletes = [], tables = "none", secrets = ["alert-channel-"]
    }
  }

  commands = {
    for name, service in local.services : name => name == "receive" ? ["receive"] : concat(
      ["run"],
      flatten([for stage in service.stages : ["--stage", stage]]),
      flatten([for job in service.jobs : ["--job", job]]),
    )
  }

  environment = {
    AWS_REGION         = var.region
    SIEM_BUCKET        = aws_s3_bucket.data.id
    SIEM_TABLE         = aws_dynamodb_table.records.name
    SIEM_QUEUE_PREFIX  = local.queue_prefix
    SIEM_SECRET_PREFIX = "${var.name}/"
    SIEM_LISTEN        = "0.0.0.0:${local.receive_port}"
  }
}

resource "aws_ecs_cluster" "main" {
  name = var.name
}

resource "aws_cloudwatch_log_group" "program" {
  for_each = local.services

  name              = "/${var.name}/${each.key}"
  retention_in_days = 30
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
    name         = each.key
    image        = var.image
    essential    = true
    command      = local.commands[each.key]
    environment  = [for name, value in local.environment : { name = name, value = value }]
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
  desired_count   = each.value.count
  launch_type     = "FARGATE"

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

  depends_on = [aws_lb_listener.https, aws_iam_role_policy.start, aws_iam_role_policy.program]
}
