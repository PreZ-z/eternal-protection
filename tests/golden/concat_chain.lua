-- Chained concat: RegOp.CONCAT is R(B).. ... ..R(C) inclusive
-- Phase 10 gap (misattributed to RegCompiler); fixed Phase 11 in VIP SoA / vip-sim.
local a, b, c = "a", ":", "b"
print(a .. b .. c)
print("w" .. "x" .. "y" .. "z")
print("hi" .. " " .. "ep")
