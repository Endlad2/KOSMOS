#!/usr/bin/env python3
"""Stage a user-supplied ReactOS AMD64 Calculator into a disposable KOSMOS disk."""

import argparse
from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import kosmos_build as kosmos

KNOWN = "a929c8ec2f8f0ea049b5e3f25a49eb7954a0af64beb4ea5b2a15183d183ec104"

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("calc", type=Path, help="unmodified AMD64 ReactOS system32/calc.exe")
    args = parser.parse_args()
    calc = args.calc.resolve()
    data = calc.read_bytes()
    if sha256(data).hexdigest() != KNOWN:
        parser.error("this is not the verified ReactOS AMD64 Calc; see docs/reactos-calc.md")
    kosmos.build_dlls()
    disk = kosmos.build_data_disk(
        shell="CALC.EXE", name="reactos-calc-data.img", extra="nomenu", menu_timeout=0
    )
    kosmos.mcopy(disk, calc, "KOSMOS/SYSTEM32/CALC.EXE")

if __name__ == "__main__":
    main()
