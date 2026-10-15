-- Nested remotes table with method (FireServer-style)
local remotes = {
  Damage = {
    FireServer = function(self, amt)
      return amt * 2
    end,
  },
}
local r = remotes.Damage
print(r:FireServer(21))
