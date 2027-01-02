from typing import Any

from moto.ec2.models.subnets import Subnet

_ASSOCIATION_ID = "ipv6-cidr-block-association.association-id"


def describe_ipv6_of_subnets() -> None:
    """`moto` cannot find a subnet by its IPv6 network, and garbles the state of that."""
    get_filter_value = Subnet.get_filter_value

    def with_ipv6(self: Subnet, filter_name: str, method_name: str | None = None) -> Any:
        if filter_name == _ASSOCIATION_ID:
            return list(self.ipv6_cidr_block_associations)
        return get_filter_value(self, filter_name, method_name)

    def associated(self: Subnet) -> list[dict[str, Any]]:
        return [
            {
                "ipv6CidrBlock": association["ipv6CidrBlock"],
                "associationId": association["associationId"],
                "ipv6CidrBlockState": {"state": "associated"},
            }
            for association in self.ipv6_cidr_block_associations.values()
            if association["ipv6CidrBlockState"]["State"] == "associated"
        ]

    Subnet.get_filter_value = with_ipv6  # type: ignore[method-assign]
    Subnet.ipv6_cidr_block_association_set = property(associated)  # type: ignore[assignment,method-assign]
