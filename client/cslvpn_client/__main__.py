"""Точка входа: python -m cslvpn_client [--cli args]"""
import sys


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] in {"--help", "-h"}:
        print("cslvpn — клиент CSL-VPN\n"
              "  python -m cslvpn_client               графический интерфейс\n"
              "  python -m cslvpn_client --setup       только мастер установки\n"
              "  python -m cslvpn_client --cli ...     командная строка (см. --cli --help)")
        return 0
    if "--cli" in sys.argv:
        idx = sys.argv.index("--cli")
        from .cli import main as cli_main
        return cli_main(sys.argv[idx + 1:])
    from .gui import run
    run(setup_only="--setup" in sys.argv)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
