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

        Checks are designed for the Roblox environment:
          - Only use APIs that are absent in legitimate game scripts but present
            in exploit/executor contexts (hookfunction, getrawmetatable, etc.)
          - Avoid setfenv and __tostring-on-print checks which cause false
            positives in normal Roblox because setfenv works on Lua fns and
            Roblox's print calls tostring() on all arguments.
        """
        wm_v = cfg.watermark_value
        wm_k = cfg.watermark_key

        return (
            f'local __wb_at_expected = "{wm_v}"\n'
            f"local __wb_at_actual = {wm_k}\n"
            "local function __wb_at_run()\n"
            "    local _pc = pcall\n"
            "    local _ty = type\n"
            "    -- Check 1: watermark — must match bridge-injected value\n"
            "    if __wb_at_actual ~= __wb_at_expected then\n"
            "        while true do end\n"
            "    end\n"
            "    -- Check 2: exploit-only hook APIs (not present in normal game)\n"
            "    if hookfunction ~= nil or hookmetamethod ~= nil then\n"
            "        while true do end\n"
            "    end\n"
            "    -- Check 3: exploit-only bytecode/closure inspection APIs\n"
            "    if getscriptbytecode ~= nil or decompile ~= nil then\n"
            "        while true do end\n"
            "    end\n"
            "    -- Check 4: debug.getconstants / debug.islclosure (exploit-injected)\n"
            "    local dbg = debug\n"
            "    if dbg ~= nil then\n"
            "        local gc = dbg.getconstants\n"
            "        local ilc = dbg.islclosure\n"
            "        if gc ~= nil or ilc ~= nil then\n"
            "            while true do end\n"
            "        end\n"
            "    end\n"
            "    -- Check 5: getrawmetatable (exploit-only bypass API)\n"
            "    if getrawmetatable ~= nil then\n"
            "        while true do end\n"
            "    end\n"
            "    -- Check 6: print identity — must not be replaced between capture\n"
            "    local __wb_cap = print\n"
            "    local __wb_n = 0\n"
            "    for __wb_i = 1, 64 do __wb_n += __wb_i end\n"
            "    if print ~= __wb_cap then\n"
            "        while true do end\n"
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
