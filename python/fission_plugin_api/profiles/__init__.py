"""Source-compatibility profiles: one tool's public script API over Fission.

Each profile installs the tool's module names into `sys.modules` and returns
the globals that tool gives a script. A name a profile does not define is
missing (ImportError / AttributeError); a name it defines but cannot answer
truthfully raises `ProtocolError("unsupported", ...)`. Nothing returns a
placeholder.
"""
import sys
from types import ModuleType

from .. import ProtocolError
from ..model import Program

PROFILES = ("ida", "binaryninja", "ghidra", "angr", "r2")
ALIASES = {"bn": "binaryninja", "radare2": "r2", "r2pipe": "r2"}


def module(name, **attrs):
    """Register `name` (and its parent packages) with exactly `attrs`."""
    if name in sys.modules:
        raise ProtocolError("profile_conflict", name)
    obj = ModuleType(name)
    obj.__dict__.update(attrs)
    sys.modules[name] = obj
    parent, _, child = name.rpartition(".")
    if parent:
        setattr(sys.modules[parent] if parent in sys.modules else module(parent), child, obj)
    return obj


def unsupported(what):
    raise ProtocolError("unsupported", what)


def install(profile, client, binary=None):
    profile = ALIASES.get(profile, profile)
    program = Program(client, binary)
    if profile == "ida":
        from . import ida as impl
    elif profile == "binaryninja":
        from . import binaryninja as impl
    elif profile == "ghidra":
        from . import ghidra as impl
    elif profile == "angr":
        from . import angr as impl
    elif profile == "r2":
        from . import r2 as impl
    else:
        raise ProtocolError("unsupported", profile)
    return impl.install(program)
