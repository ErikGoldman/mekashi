"""`moto` behaves like AWS and keeps everything in memory. This adds what we need beyond it."""

from stand_in_for_aws.glue_versions import refuse_old_versions
from stand_in_for_aws.permissions import name_resources
from stand_in_for_aws.policy_text import write_policies_without_spaces
from stand_in_for_aws.scaling_tags import answer_questions_about_tags
from stand_in_for_aws.subnet_ipv6 import describe_ipv6_of_subnets


def complete_moto() -> None:
    """Call it once, before the server starts."""
    refuse_old_versions()
    name_resources()
    write_policies_without_spaces()
    answer_questions_about_tags()
    describe_ipv6_of_subnets()
