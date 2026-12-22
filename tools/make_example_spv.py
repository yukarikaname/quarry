#!/usr/bin/env python3
"""Regenerates tests/fixtures/example.spv.

Layout (all ids):
  %5  = OpTypeVoid            %6  = OpTypeInt 32 1
  %7  = OpTypeFunction void() %8  = OpTypeFunction int(int)
  %9  = OpConstant int 9      %10 = square's parameter
  %11 = square's label        %12 = main's label
  %13 = OpTypePointer Function int   (added for loadstore coverage)
  %14 = OpConstant int 42             (added for loadstore coverage)
  %15 = loadstore function  %16 = its variable  %17 = its label
  %18 = value loaded inside loadstore

Functions: square (id %2, returns a*b), main (id %1, calls square),
loadstore (id %15, exercises OpVariable/OpLoad/OpStore rendering).
"""

import struct
from pathlib import Path

HEADER = [0x07230203, 0x00010500, 0x00070000, 19, 0x00000000]

INSTRUCTIONS = [
    # Capabilities / model / entry point / execution mode.
    [0x20011, 0x1],                                  # OpCapability Addresses
    [0x3000E, 0x0, 0x1],                             # OpMemoryModel
    [0x5000F, 0x5, 0x1, 0x6E69616D, 0x0],            # OpEntryPoint GLCompute %1 "main"
    [0x60010, 0x1, 0x11, 0x1, 0x1, 0x1],             # OpExecutionMode %1 LocalSize 1 1 1
    # Debug names.
    [0x40005, 0x1, 0x6E69616D, 0x0],                 # OpName %1 "main"
    [0x40005, 0x2, 0x61757173, 0x6572],              # OpName %2 "square"
    [0x30005, 0x3, 0x6C756D],                        # OpName %3 "mul"
    [0x40005, 0x4, 0x6C6C6163, 0x0],                 # OpName %4 "call"
    [0x50005, 0xF, 0x64616F6C, 0x726F7473, 0x65],    # OpName %15 "loadstore"
    # Types.
    [0x20013, 0x5],                                  # %5 = OpTypeVoid
    [0x40015, 0x6, 0x20, 0x1],                       # %6 = OpTypeInt 32 1
    [0x30021, 0x7, 0x5],                             # %7 = OpTypeFunction %5
    [0x40021, 0x8, 0x6, 0x6],                        # %8 = OpTypeFunction %6 %6
    [0x40020, 0xD, 0x7, 0x6],                        # %13 = OpTypePointer Function %6
    # Constants (OpConstant = 43).
    [0x4002B, 0x6, 0x9, 0x9],                        # %9 = OpConstant %6 9
    [0x4002B, 0x6, 0xE, 42],                         # %14 = OpConstant %6 42
    # square: %2 = function(int) -> int, returns %10 * %10.
    [0x50036, 0x6, 0x2, 0x0, 0x8],                   # %2 = OpFunction %6 0 %8
    [0x30037, 0x6, 0xA],                             # %10 = OpFunctionParameter %6
    [0x200F8, 0xB],                                  # %11 = OpLabel
    [0x50084, 0x6, 0x3, 0xA, 0xA],                   # %3 = OpIMul %6 %10 %10
    [0x200FE, 0x3],                                  # OpReturnValue %3
    [0x10038],                                       # OpFunctionEnd
    # main: %1 = function(void), calls square.
    [0x50036, 0x5, 0x1, 0x0, 0x7],                   # %1 = OpFunction %5 0 %7
    [0x200F8, 0xC],                                  # %12 = OpLabel
    [0x50039, 0x6, 0x4, 0x2, 0x9],                   # %4 = OpFunctionCall %6 %2 %9
    [0x200FD],                                       # OpReturn
    [0x10038],                                       # OpFunctionEnd
    # loadstore: exercises OpVariable / OpLoad / OpStore rendering.
    [0x50036, 0x5, 0xF, 0x0, 0x7],                   # %15 = OpFunction %5 0 %7
    [0x200F8, 0x11],                                 # %17 = OpLabel
    [0x4003B, 0xD, 0x10, 0x7],                       # %16 = OpVariable %13 Function
    [0x4003D, 0x6, 0x12, 0x10],                      # %18 = OpLoad %6 %16
    [0x3003E, 0x10, 0x12],                           # OpStore %16 %18
    [0x100FD],                                       # OpReturn
    [0x10038],                                       # OpFunctionEnd
]


def main() -> None:
    words = list(HEADER)
    for instruction in INSTRUCTIONS:
        word_count = len(instruction)
        opcode = instruction[0] & 0xFFFF
        first = (word_count << 16) | opcode
        words.append(first)
        words.extend(instruction[1:])
    out = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "example.spv"
    out.write_bytes(struct.pack(f"<{len(words)}I", *words))
    print(f"wrote {out} ({len(words)} words)")


if __name__ == "__main__":
    main()
