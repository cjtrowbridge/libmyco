"""Select the libmyco bootstrap implementation.
Forward CLI arguments and exit status in the current Python process.
"""

from pathlib import Path
import runpy
import sys

if __name__ == "__main__":
    sys.dont_write_bytecode = True
    runpy.run_path(str(Path(__file__).with_name("bootstrap-v1.py")), run_name="__main__")
