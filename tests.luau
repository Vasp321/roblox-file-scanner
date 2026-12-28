-- lune run tests.luau
local process = require("@lune/process")
local roblox = require("@lune/roblox")
local scanner = require("./scan")

-- name, source, severity it must get (0 = must not be listed)
local CASES = {
	{ "Clean", "print('hello')", 0 },
	{ "NormalModule", "local m = require(script.Parent.Module)\nm.start()", 0 },
	{ "SmallNumber", "local size = 50\nlocal m = require(size)", 0 },
	{ "LineComment", "-- require(1234567890)\nprint(1)", 0 },
	{ "BlockComment", "--[==[ loadstring(x) ]] still a comment ]==] print(1)", 0 },
	{ "RequireById", "require(1234567890)", 3 },
	{ "CommentInCall", "require--[[x]](1234567890)", 3 },
	{ "DashesInString", 'local a = "--" require(1234567890)', 3 },
	{ "BlockOpenInString", 'local a = "--[[" loadstring(x)() local b = "]]"', 3 },
	{ "EscapedQuote", [[local a = "\"--" loadstring(x)()]], 3 },
	{ "DashesInLongString", "local a = [[ -- ]] loadstring(x)()", 3 },
	{ "DashesInBackticks", "local a = `--` loadstring(x)()", 3 },
	{ "NestedBackticks", "local a = `{ `--{ {1}[1] }` } --` loadstring(x)()", 3 },
	{ "IdInVariable", "local id = 1234567890\nrequire(id)", 3 },
	{ "IdWithUnderscores", "local id = 1_234_567_890\nrequire(id)", 3 },
	{ "IdInTable", "local t = { id = 1234567890 }\nrequire(t.id)", 3 },
	{ "RenamedRequire", "local r = require\nr(1234567890)", 3 },
	{ "RenamedWithStoredId", "local id = 1234567890\nlocal r = require;\nr(id)", 3 },
	{ "RenamedOnly", "local require = require\nlocal m = require(script.Module)", 2 },
	{ "RequireInPcall", "pcall(require, 1234567890)", 2 },
	{ "HugeBlobIsFast", 'local a = "' .. string.rep("a", 1000000) .. '"', 2 },
	{ "StudioCheck", "if game:GetService('RunService'):IsStudio() then return end", 2 },
}

local failed = 0
local function check(label, got, want)
	if got ~= want then
		failed += 1
		print(string.format("FAIL %s: wanted %s, got %s", label, tostring(want), tostring(got)))
	end
end

local place = roblox.Instance.new("DataModel")
local home = place:GetService("ServerScriptService")
for _, case in CASES do
	local s = roblox.Instance.new("Script")
	s.Name, s.Source, s.Parent = case[1], case[2], home
end
for _, xml in { false, true } do
	local got = {}
	for _, f in scanner.scan(roblox.serializePlace(place, xml), "test place").findings do got[f.path] = f.severity end
	for _, case in CASES do
		check(case[1] .. (xml and " (xml)" or " (binary)"), got["ServerScriptService." .. case[1]] or 0, case[3])
	end
end

local model = roblox.Instance.new("Model")
model.Name = "Tree"
local part = roblox.Instance.new("Part")
part.Parent = model
local inside = roblox.Instance.new("Script")
inside.Source, inside.Parent = "print(1)", part
local result = scanner.scan(roblox.serializeModel({ model }), "test model")
check("server script inside a part of a model", result.high, 1)
check("a model has no odd places", #result.odd, 0)

print(failed == 0 and "all tests passed" or failed .. " failed")
process.exit(failed == 0 and 0 or 1)
