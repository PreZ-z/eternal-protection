-- Roblox-ish RemoteEvent table + namecall
local ev = {Name = "Damage"}
function ev:FireServer(amt)
  return self.Name .. tostring(amt)
end
print(ev:FireServer(7))
