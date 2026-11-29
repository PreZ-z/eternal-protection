-- Nested closures / factory (Roblox-ish counter pattern)
local function makeCounter(start)
  local n = start
  return function(delta)
    n = n + delta
    return function()
      return n
    end
  end
end
local step = makeCounter(0)
local read = step(5)
print(read())
print(step(2)())
