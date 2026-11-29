"""Starts the demo server on 127.0.0.1 and prints its URL, for manual testing of
the live probe. Vulnerable by default; pass --hardened for the locked-down version.
Stop with Ctrl-C. Localhost only; this serves nothing real.

  python benchmark/live/serve.py            # vulnerable demo
  python benchmark/live/serve.py --hardened # hardened demo
"""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from server import start  # noqa: E402

if __name__ == "__main__":
    vulnerable = "--hardened" not in sys.argv
    httpd, base = start(vulnerable=vulnerable)
    print(base, flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        httpd.shutdown()
