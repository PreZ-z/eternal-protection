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
        wm_v = cfg.watermark_value
        wm_k = cfg.watermark_key

        return (
            f'local __wb_at_expected = "{wm_v}"\n'
            f"local __wb_at_actual = {wm_k}\n"
            "local function __wb_at_die() while true do end end\n"
            "local function __wb_at_is_c(f)\n"
            "    local ok, s = pcall(function()\n"
            "        local d = debug\n"
            "        if d then\n"
            "            if d.info then return d.info(f, 's') end\n"
            "            if d.getinfo then\n"
            "                local i = d.getinfo(f, 'S'); return i and i.what\n"
            "            end\n"
            "        end\n"
            "    end)\n"
            "    if ok and type(s) == 'string' then\n"
            "        if s == 'Lua' then return false end\n"
            "        if s ~= 'C' and s ~= '[C]' and string.sub(s, 1, 3) ~= '[C]' then\n"
            "            if string.find(s, 'sandbox', 1, true) then return true end\n"
            "            if #s > 2 then return false end\n"
            "        end\n"
            "    end\n"
            "    local ok2, uv = pcall(function()\n"
            "        local d = debug\n"
            "        if d and d.getupvalue then return d.getupvalue(f, 1) end\n"
            "    end)\n"
            "    if ok2 and uv ~= nil then return false end\n"
            "    return true\n"
            "end\n"
            "local function __wb_at_run()\n"
            "    if __wb_at_actual ~= __wb_at_expected then __wb_at_die() end\n"
            "    local __wb_ok_ev, __wb_ev = pcall(function()\n"
            "        return (getfenv and getfenv(0)) or _G\n"
            "    end)\n"
            "    if __wb_ok_ev and type(__wb_ev) == 'table' then\n"
            "        local __wb_names = {\n"
            "            'hookfunction', 'hookmetamethod', 'newcclosure', 'replaceclosure',\n"
            "            'getrawmetatable', 'getgenv', 'getrenv', 'getsenv', 'getscriptenv',\n"
            "            'getscriptbytecode', 'decompile', 'getscriptclosure', 'getscripthash',\n"
            "            'setreadonly', 'isexecutorclosure', 'checkcaller',\n"
            "            'dumpstring', 'make_writeable',\n"
            "            'print', 'writefile', 'rconsoleprint', 'warn',\n"
            "            'loadstring'\n"
            "        }\n"
            "        for _, name in ipairs(__wb_names) do\n"
            "            local v = rawget(__wb_ev, name)\n"
            "            if type(v) == 'function' and not __wb_at_is_c(v) then\n"
            "                __wb_at_die()\n"
            "            end\n"
            "        end\n"
            "    end\n"
            "    local __wb_dbg = debug\n"
            "    local __wb_ok_tb, __wb_tb = pcall(function()\n"
            "        if __wb_dbg and __wb_dbg.traceback then\n"
            "            return __wb_dbg.traceback('WB_PROBE')\n"
            "        end\n"
            "    end)\n"
            "    if __wb_ok_tb and type(__wb_tb) == 'string' then\n"
            "        if string.find(__wb_tb, 'httplog', 1, true)\n"
            "            or string.find(__wb_tb, 'dumper', 1, true)\n"
            "            or string.find(__wb_tb, '69ms', 1, true) then\n"
            "            __wb_at_die()\n"
            "        end\n"
            "    end\n"
            "    if __wb_ok_ev and type(__wb_ev) == 'table' then\n"
            "        local __wb_gsc = rawget(__wb_ev, 'getscriptclosure')\n"
            "        local __wb_iec = rawget(__wb_ev, 'isexecutorclosure')\n"
            "        if type(__wb_gsc) == 'function' and type(__wb_iec) == 'function' then\n"
            "            local __wb_probes = {'print', 'warn', 'writefile', 'rconsoleprint', 'loadstring'}\n"
            "            for _, name in ipairs(__wb_probes) do\n"
            "                local fn = rawget(__wb_ev, name)\n"
            "                if type(fn) == 'function' then\n"
            "                    local ok1, body = pcall(__wb_gsc, fn)\n"
            "                    if ok1 and type(body) == 'function' then\n"
            "                        local ok2, is_exec = pcall(__wb_iec, body)\n"
            "                        if ok2 and is_exec == false then\n"
            "                            __wb_at_die()\n"
            "                        end\n"
            "                    end\n"
            "                end\n"
            "            end\n"
            "        end\n"
            "    end\n"
            "    local __wb_ok_g, __wb_g = pcall(function() return game end)\n"
            "    if __wb_ok_g and __wb_g ~= nil then\n"
            "        local ot, tn = pcall(typeof, __wb_g)\n"
            "        if ot and type(tn) == 'string' and tn ~= 'Instance' then __wb_at_die() end\n"
            "    end\n"
            "    local __wb_ok_w, __wb_w = pcall(function() return workspace end)\n"
            "    if __wb_ok_w and __wb_w ~= nil then\n"
            "        local ot2, tn2 = pcall(typeof, __wb_w)\n"
            "        if ot2 and type(tn2) == 'string' and tn2 ~= 'Instance' then __wb_at_die() end\n"
            "    end\n"
            "    local __wb_probe_up = function() end\n"
            "    local __wb_dbg2 = debug\n"
            "    if type(__wb_dbg2) == 'table' then\n"
            "        local __wb_gup = rawget(__wb_dbg2, 'getupvalue')\n"
            "        if type(__wb_gup) == 'function' then\n"
            "            local __wb_ok_uv, __wb_uv = pcall(__wb_gup, __wb_probe_up, 1)\n"
            "            if __wb_ok_uv and __wb_uv == nil then __wb_at_die() end\n"
            "        end\n"
            "    end\n"
            "end\n"
            "__wb_at_run()\n"
        )

    @staticmethod
    def generate_prelude_watermark(cfg: AntiTamperConfig) -> str:
        key_codes = ", ".join(str(ord(c)) for c in cfg.watermark_key)
        val_codes = ", ".join(str(ord(c)) for c in cfg.watermark_value)
        return (
            f"local _wb_at_k = _wb_char({key_codes})\n"
            f"local _wb_at_v = _wb_char({val_codes})\n"
            "H_ENV[_wb_at_k] = _wb_at_v\n"
        )
