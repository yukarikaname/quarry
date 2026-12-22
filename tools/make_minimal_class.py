#!/usr/bin/env python3
"""Generate a real Java 8 class and JAR without requiring a JDK."""
import struct
import zipfile
from pathlib import Path

cp = []
def utf8(value):
    data = value.encode("utf-8")
    cp.append(struct.pack(">BH", 1, len(data)) + data)
def cls(name_index):
    cp.append(struct.pack(">BH", 7, name_index))
def string_ref(index):
    cp.append(struct.pack(">BH", 8, index))
def nat(name, desc):
    cp.append(struct.pack(">BHH", 12, name, desc))
def member(tag, owner, nat_index):
    cp.append(struct.pack(">BHH", tag, owner, nat_index))

utf8("Example")                  # 1
cls(1)                           # 2
utf8("java/lang/Object")         # 3
cls(3)                           # 4
utf8("<init>")                   # 5
utf8("()V")                      # 6
nat(5, 6)                        # 7
member(10, 4, 7)                 # 8 Object.<init>
utf8("foo")                      # 9
utf8("bar")                      # 10
utf8("Code")                     # 11
utf8("java/lang/System")         # 12
cls(12)                          # 13
utf8("out")                      # 14
utf8("Ljava/io/PrintStream;")    # 15
nat(14, 15)                      # 16
member(9, 13, 16)                # 17 System.out
utf8("hello")                    # 18
string_ref(18)                   # 19
utf8("java/io/PrintStream")      # 20
cls(20)                          # 21
utf8("println")                  # 22
utf8("(Ljava/lang/String;)V")    # 23
nat(22, 23)                      # 24
member(10, 21, 24)               # 25 PrintStream.println
nat(10, 6)                       # 26 Example.bar
member(10, 2, 26)                # 27
utf8("SourceFile")               # 28
utf8("Example.java")             # 29


def u2(value):
    return struct.pack(">H", value)
def u4(value):
    return struct.pack(">I", value)
def attribute(name, data):
    return u2(name) + u4(len(data)) + data
def code_attr(stack, locals_, code):
    body = u2(stack) + u2(locals_) + u4(len(code)) + code + u2(0) + u2(0)
    return attribute(11, body)
def method(access, name, desc, code):
    return u2(access) + u2(name) + u2(desc) + u2(1) + code

init_code = bytes([0x2A, 0xB7, 0, 8, 0xB1])
foo_code = bytes([0xB2, 0, 17, 0x12, 19, 0xB6, 0, 25, 0xB8, 0, 27, 0xB1])
bar_code = bytes([0xB1])

out = struct.pack(">IHHH", 0xCAFEBABE, 0, 52, len(cp) + 1)
out += b"".join(cp)
out += u2(0x0021) + u2(2) + u2(4) + u2(0)  # flags, this, super, interfaces
out += u2(0)                                # fields
out += u2(3)                                # methods
out += method(0x0001, 5, 6, code_attr(1, 1, init_code))
out += method(0x0009, 9, 6, code_attr(2, 0, foo_code))
out += method(0x0009, 10, 6, code_attr(0, 0, bar_code))
out += u2(1) + attribute(28, u2(29))

root = Path(__file__).resolve().parent.parent
fixture = root / "tests" / "fixtures" / "Example.class"
fixture.write_bytes(out)
jar = root / "tests" / "fixtures" / "example.jar"
with zipfile.ZipFile(jar, "w", zipfile.ZIP_DEFLATED) as archive:
    archive.writestr("Example.class", out)
print(f"wrote {fixture} ({len(out)} bytes) and {jar} ({jar.stat().st_size} bytes)")