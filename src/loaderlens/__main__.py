"""Entry point for `python -m loaderlens` and the `loaderlens` script: see cli.py. With no
arguments it prints the version."""

from loaderlens.cli import main as cli_main


def main() -> None:
    raise SystemExit(cli_main())


if __name__ == "__main__":
    main()
