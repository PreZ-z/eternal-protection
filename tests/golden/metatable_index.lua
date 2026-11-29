-- Simple setmetatable + __index table (RegCompiler emits GETGLOBAL setmetatable)
local base = {v = 10}
local mt = {__index = base}
local o = setmetatable({x = 1}, mt)
print(o.x + o.v)
