#!/usr/bin/env python3
"""Entry point that works without installation: python3 audit.py scan <target>"""

from audit_workbench.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
