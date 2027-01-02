resource "aws_lb" "receive" {
  name                       = var.name
  load_balancer_type         = "application"
  ip_address_type            = "dualstack"
  security_groups            = [aws_security_group.load_balancer.id]
  subnets                    = aws_subnet.public[*].id
  drop_invalid_header_fields = true
}

resource "aws_lb_target_group" "receive" {
  name                 = "${var.name}-receive"
  port                 = local.receive_port
  protocol             = "HTTP"
  target_type          = "ip"
  vpc_id               = aws_vpc.main.id
  deregistration_delay = 60

  health_check {
    path     = "/healthz"
    interval = 10
  }
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.receive.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.receive.arn
  }
}

# The endpoint has no queue whose length could say how busy it is.
resource "aws_appautoscaling_target" "receive" {
  service_namespace  = "ecs"
  scalable_dimension = "ecs:service:DesiredCount"
  resource_id        = "service/${aws_ecs_cluster.main.name}/${aws_ecs_service.program["receive"].name}"
  min_capacity       = local.services.receive.count
  max_capacity       = local.many
}

resource "aws_appautoscaling_policy" "receive" {
  name               = "${var.name}-receive"
  policy_type        = "TargetTrackingScaling"
  service_namespace  = aws_appautoscaling_target.receive.service_namespace
  scalable_dimension = aws_appautoscaling_target.receive.scalable_dimension
  resource_id        = aws_appautoscaling_target.receive.resource_id

  target_tracking_scaling_policy_configuration {
    target_value = 50

    predefined_metric_specification {
      predefined_metric_type = "ECSServiceAverageCPUUtilization"
    }
  }
}
