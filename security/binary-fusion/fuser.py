"""Inspect two native Mach-O headers and launch the programs in order."""

import argparse
from pathlib import Path
import struct
import subprocess
import sys


MACH_O_HEADER = struct.Struct("<8I")
MACH_O_64 = 0xFEEDFACF
MH_EXECUTE = 2


def inspect_executable(path):
    with path.open("rb") as binary:
        header = binary.read(MACH_O_HEADER.size)

    if len(header) != MACH_O_HEADER.size:
        raise ValueError(f"{path}: incomplete Mach-O header")

    magic, cpu_type, _, file_type, command_count, _, _, _ = (
        MACH_O_HEADER.unpack(header)
    )
    if magic != MACH_O_64 or file_type != MH_EXECUTE:
        raise ValueError(f"{path}: expected a thin, little-endian 64-bit Mach-O executable")

    return f"{path}: CPU type {cpu_type:#x}, {command_count} load commands"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--inspect", action="store_true", help="print header summaries")
    mode.add_argument(
        "--split", action="store_true", help="send the second program's stdout to stderr"
    )
    args = parser.parse_args()

    try:
        first, second = args.first.resolve(), args.second.resolve()
        summaries = [inspect_executable(path) for path in (first, second)]
        if args.inspect:
            print(*summaries, sep="\n")
            return 0

        subprocess.run([first], check=True)
        subprocess.run([second], check=True, stdout=sys.stderr if args.split else None)
    except subprocess.CalledProcessError as error:
        return error.returncode if error.returncode > 0 else 128 - error.returncode
    except (OSError, ValueError) as error:
        print(f"fuser: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
