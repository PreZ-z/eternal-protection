ROBLOX_COMPAT_PRELUDE = """
Vector3 = {
    new = function(x, y, z)
        local v = { X = x or 0, Y = y or 0, Z = z or 0 }
        setmetatable(v, {
            __add = function(a, b) return Vector3.new(a.X + b.X, a.Y + b.Y, a.Z + b.Z) end,
            __sub = function(a, b) return Vector3.new(a.X - b.X, a.Y - b.Y, a.Z - b.Z) end,
            __mul = function(a, s)
                if type(s) == "number" then return Vector3.new(a.X * s, a.Y * s, a.Z * s) end
                return Vector3.new(a.X * s.X, a.Y * s.Y, a.Z * s.Z)
            end,
            __eq = function(a, b) return a.X == b.X and a.Y == b.Y and a.Z == b.Z end,
            __tostring = function(a) return string.format("%g, %g, %g", a.X, a.Y, a.Z) end,
            __index = function(t, k)
                if k == "Magnitude" then return math.sqrt(t.X * t.X + t.Y * t.Y + t.Z * t.Z) end
                if k == "Dot" then return function(self, other) return self.X * other.X + self.Y * other.Y + self.Z * other.Z end end
                return rawget(t, k)
            end,
        })
        return v
    end,
}
Vector3.zero = Vector3.new(0, 0, 0)
Vector3.one = Vector3.new(1, 1, 1)

Color3 = {
    fromRGB = function(r, g, b)
        return { R = r / 255, G = g / 255, B = b / 255 }
    end,
}

Instance = {
    new = function(className, parent)
        local children = {}
        local props = { ClassName = className, Name = className, Parent = nil }
        local inst = {}
        setmetatable(inst, {
            __index = function(_, k)
                if k == "GetChildren" then
                    return function()
                        local copy = {}
                        for i = 1, #children do copy[i] = children[i] end
                        return copy
                    end
                elseif k == "FindFirstChild" then
                    return function(_, targetName)
                        for i = 1, #children do
                            if children[i].Name == targetName then return children[i] end
                        end
                        return nil
                    end
                elseif k == "IsA" then
                    return function(_, cname) return cname == className or cname == "Instance" end
                end
                local pv = props[k]
                if pv ~= nil then return pv end
                for i = 1, #children do
                    if children[i].Name == k then return children[i] end
                end
                return nil
            end,
            __newindex = function(_, k, v)
                if k == "Parent" and v ~= nil then
                    props.Parent = v
                    table.insert(v._children_ref, inst)
                else
                    props[k] = v
                end
            end,
            __tostring = function() return props.Name end,
        })
        rawset(inst, "_children_ref", children)
        if parent ~= nil then
            inst.Parent = parent
        end
        return inst
    end,
}

workspace = Instance.new("Workspace")
local services = { Workspace = workspace }
game = {
    GetService = function(_, sname)
        if not services[sname] then
            services[sname] = Instance.new(sname)
        end
        return services[sname]
    end,
}

task = {
    spawn = function(fn, ...)
        local co = coroutine.create(fn)
        local ok, err = coroutine.resume(co, ...)
        if not ok then error(err) end
        return co
    end,
    defer = function(fn, ...)
        fn(...)
    end,
}
"""
