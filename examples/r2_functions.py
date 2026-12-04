# r2pipe: functions, disassembly and references.
import sys
import r2pipe

r2 = r2pipe.open(sys.argv[1] if len(sys.argv) > 1 else None)
r2.cmd("aaa")
for function in r2.cmdj("aflj"):
    print(hex(function["offset"]), function["name"], function["size"])
    listing = r2.cmdj(f"pdfj @ {function['offset']:#x}")
    for op in listing["ops"]:
        print(f"  {op['offset']:#x} {op['bytes']:<10} {op['disasm']}")
    for ref in r2.cmdj(f"axtj @ {function['offset']:#x}"):
        print(f"  xref from {ref['from']:#x} ({ref['type']})")
r2.quit()
