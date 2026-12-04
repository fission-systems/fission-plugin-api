# Decompile every function and list who calls into it (IDAPython).
import idautils
import idc
import ida_funcs
import ida_hexrays

if not ida_hexrays.init_hexrays_plugin():
    raise SystemExit("no decompiler")
for ea in idautils.Functions():
    func = ida_funcs.get_func(ea)
    callers = sorted({idc.get_func_name(x.frm) for x in idautils.XrefsTo(ea) if x.iscode})
    print(f"{ea:#x} {idc.get_func_name(ea)} size={func.size()} callers={callers}")
    for item in idautils.FuncItems(ea):
        print(f"  {item:#x} {idc.GetDisasm(item)}")
    try:
        print(ida_hexrays.decompile(ea))
    except ida_hexrays.DecompilationFailure as exc:
        print("  decompilation failed:", exc)
