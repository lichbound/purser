import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # purser_client, beside this package

from purser_mcp.server import main  # noqa: E402

sys.exit(main())
