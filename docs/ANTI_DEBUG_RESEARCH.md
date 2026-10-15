# Eternal Protection — Anti-Debug Research Notes

## Luraph
- Setting: "Use Debug Library" — requires full debug API
- Uses sethook / getinfo for anti-tamper and anti-beautify
- Dual-stage: deserialize VM + real VM with AT gates

## Prometheus AntiTamper
- Line hook: sethook("l"), call empty functions twice, expect called >= 2
- C-function check: debug.getinfo(f).what == "C"
- Upvalue check: debug.getupvalue(f, 1) must be nil
- string.dump(f) must fail for natives
- Traceback prefix validation

## httplog2 PEAK (dumper analyzed)
- Loads chunk as name "sandbox"
- Replaces print/type with Lua wrappers
- fenv metatable __metatable = false
- type() can return "context_type" for spy tables
- Logs calls as `_callprintN = print("...")`

## Eternal response
1. isC integrity on print/type/tostring (kill if Lua wrapper)
2. Source scan for sandbox/httplog/69ms
3. fenv mt == false detection
4. context_type detection
5. bit32 behavioral vectors
6. Active gethook probe
7. Method-table library (Luraph surface) with state-machine entry
8. 200 anti-tamper method pool (ids 0-199)

Fail-closed: error("i see you") before payload decrypt.
