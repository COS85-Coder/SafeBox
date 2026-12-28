"""Desktop launcher for the SafeBox Local MCP Bridge native app. Run with pythonw.exe: no console, no browser."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from safebox.bridge_gui import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
