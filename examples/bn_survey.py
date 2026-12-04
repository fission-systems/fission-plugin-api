# Headless Binary Ninja: load, walk sections, functions and code references.
import sys
import binaryninja

with binaryninja.load(sys.argv[1]) as view:
    view.update_analysis_and_wait()
    print("arch", view.arch.name, "entry", view.entry_function)
    for name, section in sorted(view.sections.items(), key=lambda kv: kv[1].start):
        print(f"section {name} {section.start:#x}-{section.end:#x}")
    for function in view.functions:
        refs = [hex(r.address) for r in view.get_code_refs(function.start)]
        print(f"{function.start:#x} {function.name} {function.total_bytes} refs={refs}")
        print("  first:", view.get_disassembly(function.start))
