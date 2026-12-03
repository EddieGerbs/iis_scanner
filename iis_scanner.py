#!/usr/bin/env python3
"""Backwards-compatible entry point: python3 iis_scanner.py <url> [options].
The scanner lives in the iisscan package; see README.md."""

import sys

from iisscan.cli import main

if __name__ == "__main__":
    sys.exit(main())
