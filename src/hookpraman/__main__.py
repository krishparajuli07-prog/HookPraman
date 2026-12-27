"""Run a fresh local experiment without leaving keys or data behind."""

import argparse

from .scenarios import run


def main() -> None:
    parser = argparse.ArgumentParser(description="HookPraman local repair webhook lab")
    parser.add_argument(
        "experiment", choices=("demo", "attacks", "orders", "https-demo", "restart-demo")
    )
    args = parser.parse_args()
    for row in run(args.experiment):
        print(row)


if __name__ == "__main__":
    main()
