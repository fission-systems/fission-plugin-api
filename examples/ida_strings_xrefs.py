# Which functions use which strings, and what each function calls (IDAPython).
import idautils
import idc
import ida_ida
import ida_nalt
import ida_segment

print("entry", hex(ida_ida.inf_get_start_ea()), "64-bit" if ida_ida.inf_is_64bit() else "32-bit",
      "base", hex(ida_nalt.get_imagebase()))
for seg_ea in idautils.Segments():
    seg = ida_segment.getseg(seg_ea)
    print("segment", ida_segment.get_segm_name(seg), hex(seg.start_ea), hex(seg.end_ea), seg.perm)
for s in idautils.Strings():
    users = sorted({idc.get_func_name(x.frm) for x in idautils.XrefsTo(s.ea)} - {""})
    if users:
        print(f"string {s.ea:#x} {str(s)!r} used by {users}")
for ea in idautils.Functions():
    calls = sorted({idc.get_name(x.to) or hex(x.to) for item in idautils.FuncItems(ea)
                    for x in idautils.XrefsFrom(item) if x.type == 17})
    print(f"{idc.get_func_name(ea)} calls {calls}")
