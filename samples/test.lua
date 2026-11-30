local Players = game:GetService("Players")
local RunService = game:GetService("RunService")

local function greet(player)
    local msg = "Hello, " .. player.Name .. "!"
    print(msg)
    return msg
end

local function onPlayerAdded(player)
    greet(player)
    player.CharacterAdded:Connect(function(char)
        local humanoid = char:WaitForChild("Humanoid")
        humanoid.Died:Connect(function()
            print(player.Name .. " died")
        end)
    end)
end

Players.PlayerAdded:Connect(onPlayerAdded)

for _, p in ipairs(Players:GetPlayers()) do
    onPlayerAdded(p)
end

local counter = 0
RunService.Heartbeat:Connect(function(dt)
    counter = counter + dt
    if counter >= 60 then
        counter = 0
        print("1 minute passed")
    end
end)
