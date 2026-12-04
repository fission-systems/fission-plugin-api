# angr: functions from the knowledge base, then decompile one.
import sys
import angr

project = angr.Project(sys.argv[1], auto_load_libs=False)
cfg = project.analyses.CFGFast(normalize=True)
print(project.arch.name, hex(project.loader.main_object.min_addr))
for addr, function in sorted(cfg.kb.functions.items()):
    print(hex(addr), function.name, function.size)
last = max(project.kb.functions.values(), key=lambda f: f.addr)
result = project.analyses.Decompiler(last, cfg=cfg)
print(result.codegen.text if result.codegen else "decompilation failed")
