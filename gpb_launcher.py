"""PyInstaller entrypoint for optional locally compiled Windows executables."""
from gpb.cli import main
if __name__ == '__main__':
    raise SystemExit(main())
