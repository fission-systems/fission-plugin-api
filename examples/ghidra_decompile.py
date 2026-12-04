# Ghidra script: decompile every function with DecompInterface.
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

decompiler = DecompInterface()
decompiler.openProgram(currentProgram)
functions = currentProgram.getFunctionManager().getFunctions(True)
while functions.hasNext():
    function = functions.next()
    body = function.getBody()
    print("%s %s %d" % (function.getEntryPoint(), function.getName(), body.getNumAddresses()))
    for ref in getReferencesTo(function.getEntryPoint()):
        print("  ref from %s %s" % (ref.getFromAddress(), ref.getReferenceType()))
    result = decompiler.decompileFunction(function, 30, ConsoleTaskMonitor())
    if result.decompileCompleted():
        print(result.getDecompiledFunction().getC())
    else:
        print("  failed: " + result.getErrorMessage())
