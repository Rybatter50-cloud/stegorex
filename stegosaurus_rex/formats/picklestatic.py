"""Legacy pickle `.pt` / `.bin` / `.pth` — static disassembly (plan §3.6).

Never unpickles (P-AI-5): the stream is disassembled with
``pickletools.genops`` — pure static opcode analysis, standard library only,
no new dependencies, nothing executed.  Findings are phrased as suspicious
opcode structure, never as executed code.

Flags (per plan §3.6):
  * GLOBAL references outside a conservative safe set          → PICKLE-001
  * PERSISTENT_ID / PERSISTENT_LOAD / PERSISTENT_STORE         → PICKLE-002
  * long embedded string/byte payloads (>= 1 KiB), carved and
    recursed into                                               → PICKLE-003
Severity: INFO/LOW on structural oddity; MEDIUM only for GLOBAL-outside-
safe-set or large embedded payloads.
"""
from __future__ import annotations

import pickletools

from .. import utils

# Conservative safe set for GLOBAL module references (plan §3.6).  Anything
# outside these prefixes is flagged as suspicious opcode structure.
_SAFE_GLOBAL_PREFIXES = (
    "torch", "numpy", "collections", "copyreg", "builtins", "_codecs",
    "codecs", "encodings", "functools", "itertools", "operator", "re",
    "struct", "math", "abc", "io", "os", "posix",
)
# Opcodes carrying string/bytes payloads worth carving.  genops yields bytes
# for the binary string ops and str for the unicode/text ops; both are
# captured (text is utf-8 encoded for carving).
_STRING_OPS = {"BINSTRING", "BINUNICODE", "BINUNICODE8", "BINBYTES", "BINBYTES8",
               "BYTEARRAY8", "SHORT_BINSTRING", "SHORT_BINUNICODE",
               "SHORT_BINBYTES", "STRING", "UNICODE"}
# Opcodes referencing out-of-band persistent ids (plan §3.6 "PERSISTENT_ID /
# PERSISTENT_LOAD").  Current pickletools names these PERSID (b'P', carries a
# string id) and BINPERSID (b'Q', binary reference); older pickles also used
# the PERSISTENT_* mnemonics, so all are matched.
_PERSISTENT_OPS = {"PERSID", "BINPERSID",
                   "PERSISTENT_ID", "PERSISTENT_LOAD", "PERSISTENT_STORE"}
# Walk caps (pure-Python disassembly is slow on multi-MB streams).
_MAX_OPS = 2_000_000
_EMBED_MIN = 1024       # payload size that becomes a carve candidate
_EMBED_LARGE = 16 << 10  # MEDIUM threshold


def _global_module_safe(module: str) -> bool:
    for prefix in _SAFE_GLOBAL_PREFIXES:
        if module == prefix or module.startswith(prefix + "."):
            return True
    return False


def _global_reference_safe(module: str, name: str) -> bool:
    # os is a safe module, but its process-spawning callables execute commands
    # when unpickled; keep os.path and friends quiet while flagging these.
    if module == "os" and name in ("system", "popen"):
        return False
    return _global_module_safe(module)


def _resolve_stack_globals(ops) -> list:
    """Simulate the small string/memo stack needed for STACK_GLOBAL.

    Returns [(offset, "module name"), ...] for STACK_GLOBAL opcodes.  This is
    static disassembly: no pickle object is executed.
    """
    memo = {}
    stack = []
    next_memo = 0
    resolved = []
    _push_ops = _STRING_OPS | {"UNICODE"}
    _memo_put = {"PUT", "BINPUT", "LONG_BINPUT"}
    _memo_get = {"GET", "BINGET", "LONG_BINGET"}
    for name, arg, pos in ops:
        if name in _push_ops:
            if isinstance(arg, str):
                stack.append(arg)
            elif isinstance(arg, (bytes, bytearray)):
                stack.append(bytes(arg).decode("utf-8", "replace"))
        elif name == "MEMOIZE":
            if stack:
                memo[next_memo] = stack[-1]
            next_memo += 1
        elif name in _memo_put:
            try:
                idx = int(arg)
            except Exception:
                continue
            if stack:
                memo[idx] = stack[-1]
        elif name in _memo_get:
            try:
                idx = int(arg)
            except Exception:
                continue
            if idx in memo:
                stack.append(memo[idx])
        elif name == "DUP" and stack:
            stack.append(stack[-1])
        elif name in ("POP",):
            if stack:
                stack.pop()
        elif name == "MARK":
            stack.append(None)
        elif name == "STACK_GLOBAL":
            if len(stack) >= 2:
                gname = stack.pop()
                gmodule = stack.pop()
                if isinstance(gmodule, str) and isinstance(gname, str):
                    resolved.append((pos, f"{gmodule} {gname}"))
            elif stack:
                stack.pop()
        elif name in ("TUPLE", "TUPLE1", "TUPLE2", "TUPLE3", "LIST"):
            # Best-effort: normalize tuple/list operands to a non-string
            # sentinel so they cannot be mistaken for module/name strings.
            if name == "TUPLE" and None in stack:
                while stack and stack[-1] is not None:
                    stack.pop()
                if stack:
                    stack.pop()
                stack.append(None)
            elif stack:
                stack[-1] = None
    return resolved


def analyze(ctx, identifications=None):
    ident_ids = {i.get("format_id") if isinstance(i, dict) else i.format_id
                 for i in (identifications or ctx.identifications)}
    if "pickle" not in ident_ids:
        return
    data = ctx.data[: min(ctx.size, ctx.options.max_bytes)]
    if not isinstance(data, (bytes, bytearray)):
        data = bytes(data)  # genops needs bytes/bytearray, not mmap
    _analyze_pickle(ctx, data)


def _analyze_pickle(ctx, data: bytes):
    with ctx.check("PICKLE-STRUCT", "pickle") as ck:
        if len(data) < 2:
            ck.unavailable("stream too short to be a pickle")
            return
        ops = []
        error = None
        truncated = False
        try:
            for op, arg, pos in pickletools.genops(data):
                ops.append((op.name, arg, pos))
                if len(ops) >= _MAX_OPS:
                    truncated = True
                    break
        except Exception as exc:  # noqa: BLE001
            error = f"{type(exc).__name__}: {exc}"
        if not ops:
            ck.unavailable(f"pickle disassembly produced no opcodes ({error or 'empty'})")
            return
        census = {}
        for name, _arg, _pos in ops:
            census[name] = census.get(name, 0) + 1
        ck.details = {
            "opcodes": len(ops), "distinct_opcodes": len(census),
            "top_opcodes": sorted(census.items(), key=lambda kv: -kv[1])[:12],
            "disassembly_error": error, "walk_truncated": truncated,
            "note": "static disassembly via pickletools.genops; nothing executed (P-AI-5)",
        }
        if error and len(ops) < 8:
            ck.partial = True
            ck.reason = f"disassembly stopped early: {error}"
            return
        if truncated:
            ck.partial = True
            ck.reason = f"opcode walk capped at {_MAX_OPS} opcodes"

        # PICKLE-001: GLOBAL outside the conservative safe set
        globals_seen = 0
        for pos, arg in _resolve_stack_globals(ops):
            globals_seen += 1
            parts = arg.split(" ", 1)
            module = parts[0] if parts else ""
            gname = parts[1] if len(parts) > 1 else ""
            if _global_reference_safe(module, gname):
                continue
            ctx.finding("PICKLE-001", "MEDIUM",
                        f"STACK_GLOBAL opcode at offset {pos} references '{arg[:100]}' — "
                        "outside the conservative safe set (suspicious opcode "
                        "structure; nothing is executed)",
                        confidence="MEDIUM", category="structure", carrier="pickle",
                        evidence={"offsets": [pos], "global": arg[:200],
                                  "hex": utils.hexdump(data[pos:pos + 48], 48)})
        for name, arg, pos in ops:
            if name != "GLOBAL" or not isinstance(arg, str):
                continue
            globals_seen += 1
            parts = arg.split(" ", 1)
            module = parts[0] if parts else ""
            gname = parts[1] if len(parts) > 1 else ""
            if _global_reference_safe(module, gname):
                continue
            ctx.finding("PICKLE-001", "MEDIUM",
                        f"GLOBAL opcode at offset {pos} references '{arg[:100]}' — "
                        "outside the conservative safe set (suspicious opcode "
                        "structure; nothing is executed)",
                        confidence="MEDIUM", category="structure", carrier="pickle",
                        evidence={"offsets": [pos], "global": arg[:200],
                                  "hex": utils.hexdump(data[pos:pos + 48], 48)})

        # PICKLE-002: persistent-id opcodes
        for name, arg, pos in ops:
            if name in _PERSISTENT_OPS:
                ctx.finding("PICKLE-002", "LOW",
                            f"{name} opcode at offset {pos} — persistent-id state "
                            "outside the stream (suspicious opcode structure)",
                            confidence="MEDIUM", category="structure", carrier="pickle",
                            evidence={"offsets": [pos], "opcode": name,
                                      "arg": str(arg)[:120]})

        # PICKLE-003: long embedded string/byte payloads → carve + recurse
        for name, arg, pos in ops:
            if name not in _STRING_OPS:
                continue
            if isinstance(arg, str):
                payload = arg.encode("utf-8", "replace")
            elif isinstance(arg, (bytes, bytearray)):
                payload = bytes(arg)
            else:
                continue
            if len(payload) < _EMBED_MIN:
                continue
            sev = "MEDIUM" if len(payload) >= _EMBED_LARGE else "LOW"
            magic = utils.looks_like_container_magic(payload)
            ctx.finding("PICKLE-003", sev,
                        f"{name} opcode at offset {pos} embeds a {len(payload)}-byte "
                        "payload" + (f" — begins with {magic}" if magic else ""),
                        confidence="MEDIUM", category="stego" if len(payload) >= _EMBED_LARGE
                        else "structure", carrier="pickle",
                        evidence={"offsets": [pos], "opcode": name, "size": len(payload),
                                  "hex": utils.hexdump(payload, 32), "magic": magic})
            art = ctx.save_artifact(f"pickle_embedded_{pos}.bin", payload,
                                    "embedded-payload",
                                    f"{len(payload)} bytes embedded via {name}",
                                    source_offset=pos)
            if art:
                ctx.recurse(payload, label=f"pickle-{name}-{pos}",
                            edge=f"pickle:{name}@{pos}", source_offset=pos)

        # trailing data after a clean single-stream disassembly
        stop_positions = [pos for name, _a, pos in ops if name == "STOP"]
        if stop_positions and not error and not truncated:
            end = stop_positions[0] + 1
            trail = data[end:]
            if trail and any(trail):
                ctx.finding("PICKLE-003", "MEDIUM" if len(trail) >= 16 else "LOW",
                            f"{len(trail)} byte(s) of data after the first complete "
                            "pickle stream (STOP)",
                            confidence="MEDIUM", category="stego", carrier="pickle",
                            evidence={"offsets": [end, len(data)], "size": len(trail),
                                      "hex": utils.hexdump(trail, 32)})
                art = ctx.save_artifact(f"pickle_trailing_{end}.bin", trail[: 1 << 20],
                                        "trailing-data", "Trailing data after pickle stream",
                                        source_offset=end)
                if art:
                    ctx.recurse(trail[: 1 << 20], label="pickle-trailing",
                                edge="pickle:trailing", source_offset=end)
