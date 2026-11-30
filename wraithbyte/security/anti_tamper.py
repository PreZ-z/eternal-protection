"""
Anti-tamper protection layer — MoonSec V3 inspired.

Checks (all run inside the VM as encrypted bytecode):
  1. Watermark        — bridge sets a build-specific secret in _G; VM constant must match
  2. debug.getinfo    — detects Lua-wrapped (hook) loadstring / pcall
  3. getconstants/islclosure — detects exploit-side introspection APIs
  4. setfenv          — detects successful environment hijack
  5. print identity   — print captured at start must equal print after some work
  6. __tostring probe — bait object passed to print; unexpected __tostring call = hook

Usage in pipeline:
    cfg   = AntiTamperInjector.derive_config(build_config.master_seed)
    src   = AntiTamperInjector.generate_luau_source(cfg)   # prepend to user source
    pre   = AntiTamperInjector.generate_prelude_watermark(cfg)  # inject into bridge
"""

from __future__ import annotations

from dataclasses import dataclass

from wraithbyte.diversification import WraithDRBG


@dataclass(frozen=True)
class AntiTamperConfig:
    watermark_value: str
    watermark_key: str


class AntiTamperInjector:
    @staticmethod
    def derive_config(master_seed: bytes) -> AntiTamperConfig:
        drbg = WraithDRBG(master_seed, "ANTI_TAMPER_CONFIG_V1")
        wm_bytes = drbg.randbytes(16)
        wm_value = wm_bytes.hex().upper()
        key_bytes = drbg.randbytes(5)
        wm_key = "__wb_" + key_bytes.hex()
        return AntiTamperConfig(watermark_value=wm_value, watermark_key=wm_key)

    @staticmethod
    def generate_luau_source(cfg: AntiTamperConfig) -> str:
        """
        Return Luau source that gets prepended to user code before compilation.
        It ends up as encrypted bytecode inside the VM_B blob.

        The watermark_key variable is accessed via GETGLOBAL, so the VM reads
        it from env (= H_ENV = _G).  The bridge sets H_ENV[watermark_key]
        before the VM runs, so the value is present exactly when execution is
        legitimate.
        """
        wm_v = cfg.watermark_value
        wm_k = cfg.watermark_key

        return (
            f'local __wb_at_expected = "{wm_v}"\n'
            f"local __wb_at_actual = {wm_k}\n"
            "local function __wb_at_run()\n"
            "    local _pc = pcall\n"
            "    local _ty = type\n"
            "    local _sm = setmetatable\n"
            "    -- Check 1: watermark\n"
            "    if __wb_at_actual ~= __wb_at_expected then\n"
            "        while true do end\n"
            "    end\n"
            "    -- Check 2: debug.getinfo — detect Lua-hooked C functions\n"
            "    local dbg = debug\n"
            "    if dbg ~= nil then\n"
            "        local gi = dbg.getinfo\n"
            "        if gi ~= nil then\n"
            "            local function __wb_at_chk(fn)\n"
            "                if fn == nil then return end\n"
            "                local ok, inf = _pc(gi, fn, \"S\")\n"
            "                if ok and inf ~= nil then\n"
            "                    local w = inf.what\n"
            "                    if _ty(w) == \"string\" and #w == 3 then\n"
            "                        while true do end\n"
            "                    end\n"
            "                end\n"
            "            end\n"
            "            __wb_at_chk(pcall)\n"
            "            __wb_at_chk(loadstring)\n"
            "        end\n"
            "        -- Check 3: getconstants / islclosure detection\n"
            "        local gc = dbg.getconstants\n"
            "        local ilc = dbg.islclosure\n"
            "        if gc ~= nil and ilc ~= nil then\n"
            "            _pc(function()\n"
            "                if ilc(pcall) then while true do end end\n"
            "                local ok2 = _pc(gc, pcall)\n"
            "                if ok2 then while true do end end\n"
            "            end)\n"
            "            _pc(function()\n"
            "                local ls = loadstring\n"
            "                if ls ~= nil then\n"
            "                    if ilc(ls) then while true do end end\n"
            "                    local ok3 = _pc(gc, ls)\n"
            "                    if ok3 then while true do end end\n"
            "                end\n"
            "            end)\n"
            "        end\n"
            "    end\n"
            "    -- Check 4: setfenv detection\n"
            "    if setfenv ~= nil then\n"
            "        local __wb_pf = function() return 0 end\n"
            "        local ok4 = _pc(setfenv, __wb_pf, {})\n"
            "        if ok4 then while true do end end\n"
            "    end\n"
            "    -- Check 5: print identity\n"
            "    local __wb_cap = print\n"
            "    local __wb_n = 0\n"
            "    for __wb_i = 1, 64 do __wb_n += __wb_i end\n"
            "    if print ~= __wb_cap then\n"
            "        while true do end\n"
            "    end\n"
            "    -- Check 6: __tostring probe on print\n"
            "    if __wb_cap ~= nil then\n"
            "        local __wb_seen = false\n"
            "        local __wb_orig = print\n"
            "        print = function(_a) __wb_seen = true end\n"
            "        local __wb_bait = _sm({}, {__tostring = function()\n"
            "            __wb_seen = true\n"
            "            return \"\"\n"
            "        end})\n"
            "        _pc(__wb_orig, __wb_bait)\n"
            "        print = __wb_orig\n"
            "        if __wb_seen then\n"
            "            while true do end\n"
            "        end\n"
            "    end\n"
            "end\n"
            "__wb_at_run()\n"
        )

    @staticmethod
    def generate_prelude_watermark(cfg: AntiTamperConfig) -> str:
        """
        Return Luau snippet injected into the bridge prelude (before H_ENV is used).
        Sets H_ENV[watermark_key] = watermark_value using _wb_char byte arrays so
        neither the key name nor the value appears as a plain string in the output.
        """
        key_codes = ", ".join(str(ord(c)) for c in cfg.watermark_key)
        val_codes = ", ".join(str(ord(c)) for c in cfg.watermark_value)
        return (
            f"local _wb_at_k = _wb_char({key_codes})\n"
            f"local _wb_at_v = _wb_char({val_codes})\n"
            "H_ENV[_wb_at_k] = _wb_at_v\n"
        )
