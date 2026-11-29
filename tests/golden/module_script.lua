-- ModuleScript-style return table
local M = {}
M.VERSION = 2
function M.add(a, b)
  return a + b
end
function M.greet(name)
  return "hi " .. name
end
print(M.add(3, 4))
print(M.greet("ep"))
return M
