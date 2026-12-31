from moto.applicationautoscaling.responses import ApplicationAutoScalingResponse


def answer_questions_about_tags() -> None:
    """`moto` fails at them, and OpenTofu would ask forever. It keeps no tags, so there are none."""

    def list_tags_for_resource(_: ApplicationAutoScalingResponse) -> str:
        return '{"Tags": {}}'

    ApplicationAutoScalingResponse.list_tags_for_resource = (  # type: ignore[attr-defined]
        list_tags_for_resource
    )
