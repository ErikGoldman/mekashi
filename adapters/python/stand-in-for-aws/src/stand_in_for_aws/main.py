from moto.server import main as serve

from stand_in_for_aws import complete_moto


def main() -> None:
    complete_moto()
    serve()
