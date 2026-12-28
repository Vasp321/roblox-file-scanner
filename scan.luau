-- Static security scan of a Roblox place or model, read as data: nothing in the file ever runs.
-- Returns a table with the counts and a readable report. A clean result is NOT proof that a file is safe.
local roblox = require("@lune/roblox")

-- severity 3 = loads or runs code at runtime / web requests; 2 = hiding, gating or server control; 1 = worth a look
local RULES = {
	{ 3, "require(number)", "require%s*%(%s*%d" },
	{ 3, "require(computed id)", "require%s*%(%s*tonumber" },
	{ 3, "require(computed id)", "require%s*%(%s*%(" },
	{ 3, "require(computed id)", "require%s*%(%s*[%w_]+%s*[%+%-%*/]" },
	{ 3, "require(joined string)", "require%s*%(%s*[%w_\"']+%s*%.%." },
	{ 2, "require renamed", "=%s*require%s+[%a_]" },
	{ 2, "require renamed", "=%s*require%s*[;,}]" },
	{ 2, "require through pcall", "pcall%s*%(%s*require" },
	{ 3, "loadstring", "loadstring" },
	{ 3, "InsertService", "InsertService" },
	{ 3, "LoadAsset", "LoadAsset" },
	{ 3, "GetObjects", "GetObjects" },
	{ 3, "HttpGet", "HttpGet" },
	{ 3, "getfenv/setfenv", "[gs]etfenv" },
	{ 3, "raw metatable", "rawmetatable" },
	{ 3, "web request", "RequestAsync" },
	{ 3, "web request", "PostAsync" },
	{ 3, "web request", "GetAsync%s*%(%s*[\"']https?:" },
	{ 2, "HttpService", "HttpService" },
	{ 2, "Studio check", "IsStudio" },
	{ 2, "place/game id check", "game%.PlaceId" },
	{ 2, "place/game id check", "game%.GameId" },
	{ 2, "creator check", "CreatorId" },
	{ 2, "user id allow-list", "UserId%s*[=~]=%s*%d%d%d%d%d" },
	{ 2, "user id list", "{%s*%d%d%d%d%d%d+%s*,%s*%d%d%d%d%d%d+" },
	{ 2, "string.reverse", "string%.reverse" },
	{ 2, "byte/char building", "string%.char" },
	{ 2, "byte/char building", "string%.byte" },
	{ 2, "escaped bytes", "\\%d%d?%d?\\%d%d?%d?\\%d%d?%d?\\%d%d?%d?" },
	{ 2, "hex escapes", "\\x%x%x\\x%x%x\\x%x%x" },
	{ 2, "long encoded blob", "[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w[%w%+/=]%w" },
	{ 2, "kick", ":Kick%s*%(" },
	{ 2, "teleport", "TeleportService" },
	{ 2, "cross-server messages", "MessagingService" },
	{ 2, "datastore wipe", "RemoveAsync" },
	{ 1, "purchase prompt", "Prompt%a*Purchase" },
	{ 1, "chat/command hook", "Chatted" },
	{ 1, "global table", "_G%." },
	{ 1, "shared table", "shared%." },
}

local NORMAL_HOMES = { ServerScriptService = true, StarterPlayer = true, StarterGui = true, ReplicatedStorage = true,
	ServerStorage = true, StarterPack = true, ReplicatedFirst = true, Workspace = true }

-- Names used by known backdoor kits
local KNOWN = { CoreTextureSystem = true, cTextureManager = true, TextureConfiguration = true, CoreValidation = true }

-- Removes comments the way Luau reads them. Strings are followed properly, because `local a = "--" require(123)`
-- is running code, not a comment, and a simple find-and-replace would hide it.
local function stripComments(src)
	local out, stack, i, n = {}, { { kind = "code", depth = 0 } }, 1, #src
	while i <= n do
		local top = stack[#stack]
		if top.kind == "code" then
			local at = string.find(src, "[\"'`%-%[{}]", i)
			if not at then table.insert(out, string.sub(src, i)) break end
			table.insert(out, string.sub(src, i, at - 1))
			local c = string.sub(src, at, at)
			local isComment = string.sub(src, at, at + 1) == "--"
			local eq = string.match(src, isComment and "^%-%-%[(=*)%[" or "^%[(=*)%[", at)
			if eq then
				local _, stop = string.find(src, "]" .. eq .. "]", at, true)
				stop = stop or n
				table.insert(out, isComment and " " or string.sub(src, at, stop))
				i = stop + 1
			elseif isComment then
				i = string.find(src, "\n", at, true) or n + 1
				table.insert(out, " ")
			elseif c == '"' or c == "'" then
				local j = at + 1
				while j <= n do
					local d = string.sub(src, j, j)
					if d == "\\" then j += 1 elseif d == c or d == "\n" then break end
					j += 1
				end
				table.insert(out, string.sub(src, at, j))
				i = j + 1
			else
				table.insert(out, c)
				i = at + 1
				if c == "`" then
					table.insert(stack, { kind = "text", depth = 0 })
				elseif c == "{" then
					top.depth += 1
				elseif c == "}" then
					if top.depth > 0 then top.depth -= 1 elseif #stack > 1 then table.remove(stack) end
				end
			end
		else -- the text of a `backtick string`; {braces} inside it hold code again
			local at = string.find(src, "[\\`{]", i)
			if not at then table.insert(out, string.sub(src, i)) break end
			local c = string.sub(src, at, at)
			local stop = if c == "\\" then at + 1 else at
			table.insert(out, string.sub(src, i, stop))
			i = stop + 1
			if c == "`" then table.remove(stack) elseif c == "{" then table.insert(stack, { kind = "code", depth = 0 }) end
		end
	end
	return table.concat(out)
end

-- An asset id that reaches require in a roundabout way: kept in a variable first, or loaded through another name
-- for require. %f starts only at the front of a word: without it one huge encoded string takes minutes.
local function indirectRequires(src)
	local function isId(text)
		local value = tonumber((string.gsub(text, "_", "")))
		return value ~= nil and value >= 1e6
	end
	local ids, loaders = {}, { require = true }
	for name, number in string.gmatch(src, "%f[%w_]([%a_][%w_]*)%s*=%s*(%d[%w_]*)") do
		if isId(number) then ids[name] = true end
	end
	for name, after in string.gmatch(src, "%f[%w_]([%a_][%w_]*)%s*=%s*require%f[^%w_]%s*()") do
		if string.sub(src, after, after) ~= "(" then loaders[name] = true end
	end
	local count = 0
	for name, arg in string.gmatch(src, "%f[%w_]([%a_][%w_]*)%s*%(%s*([%w_%.]+)%s*%)") do
		if loaders[name] and (ids[string.match(arg, "[%w_]*$")] or (name ~= "require" and isId(arg))) then count += 1 end
	end
	return count
end

-- Backdoors often sit deep in a model beside a harmless-looking helper, with the id to load kept as an attribute
local function hidden(d)
	local out = {}
	if KNOWN[d.Name] then table.insert(out, "name of a known backdoor kit") end
	local ok, attributes = pcall(function() return d:GetAttributes() end)
	for k, v in (ok and attributes or {}) do
		local text = if type(v) == "number" then string.format("%.0f", v) elseif type(v) == "string" then v else ""
		local digits = string.match((string.gsub(text, "%s", "")), "^%d+$")
		if digits and #digits >= 7 and #digits <= 16 then
			table.insert(out, "attribute " .. k .. " = " .. digits .. " (could be an id to load)")
		end
	end
	if d.ClassName == "Script" and d:FindFirstAncestorWhichIsA("BasePart") then table.insert(out, "server script inside a part") end
	return out
end

local function longestLine(src)
	local most = 0
	for line in string.gmatch(src, "[^\r\n]+") do most = math.max(most, #line) end
	return most
end

local function read(raw)
	if string.sub(raw, 1, 8) ~= "<roblox!" then
		local at = string.find(raw, "<roblox", 1, true)
		if at then
			raw = string.sub(raw, at)
			-- some save tools write numbers the reader refuses
			for _, bad in { "-nan(ind)", "nan(ind)", "-nan", "nan", "-inf", "inf", "NAN", "INF", "-INF" } do
				raw = string.gsub(raw, ">" .. string.gsub(bad, "%p", "%%%0") .. "<", ">0<")
			end
		end
	end
	return roblox.deserializePlace(raw)
end

local function scan(raw, name)
	local root = read(raw)
	local isPlace = false
	for _, child in root:GetChildren() do
		if NORMAL_HOMES[child.ClassName] then isPlace = true end
	end

	local findings, odd, byService = {}, {}, {}
	local scripts, empty, disabled = 0, 0, 0
	for _, d in root:GetDescendants() do
		if not d:IsA("LuaSourceContainer") then continue end
		scripts += 1
		local full = d:GetFullName()
		local service = string.match(full, "^([^%.]+)") or "?"
		byService[service] = (byService[service] or 0) + 1
		local ok, source = pcall(function() return d.Source end)
		local src = stripComments(ok and source or "")
		if not string.find(src, "%S") then empty += 1 end
		local okDisabled, off = pcall(function() return d.Disabled end)
		if okDisabled and off then disabled += 1 end
		local okContext, context = pcall(function() return tostring(d.RunContext) end)
		if isPlace and not NORMAL_HOMES[service] then table.insert(odd, full .. " (" .. d.ClassName .. ", in " .. service .. ")") end
		if okContext and string.find(context, "Plugin") then table.insert(odd, full .. " (RunContext Plugin)") end

		local severity, hits = 0, {}
		for _, h in hidden(d) do table.insert(hits, h); severity = 3 end
		local indirect = indirectRequires(src)
		if indirect > 0 then table.insert(hits, "require of an id in a roundabout way x" .. indirect); severity = 3 end
		for _, rule in RULES do
			local _, n = string.gsub(src, rule[3], "")
			if n > 0 then
				table.insert(hits, rule[2] .. " x" .. n)
				severity = math.max(severity, rule[1])
			end
		end
		local longest = longestLine(src)
		if longest > 1500 then table.insert(hits, "very long line (" .. longest .. " chars)"); severity = math.max(severity, 2) end
		if severity > 0 then
			local inPart = d:FindFirstAncestorWhichIsA("BasePart") and ", inside a part" or ""
			table.insert(findings, { severity = severity, path = full,
				text = full .. " [" .. d.ClassName .. inPart .. ", " .. #src .. " chars]: " .. table.concat(hits, ", ") })
		end
	end
	table.sort(findings, function(a, b)
		if a.severity ~= b.severity then return a.severity > b.severity end
		return a.path < b.path
	end)

	local high, medium = 0, 0
	for _, f in findings do if f.severity == 3 then high += 1 elseif f.severity == 2 then medium += 1 end end
	local L = {
		"SECURITY SCAN (static, nothing ran): " .. name,
		"A clean result is not proof. Code loaded at runtime (require by id, InsertService, GetObjects,",
		"HttpGet + loadstring) is not in this file, and files saved from live games usually lack server scripts.",
		"",
		string.format("scripts %d (empty %d, disabled %d)", scripts, empty, disabled),
		string.format("HIGH: %d   MEDIUM: %d   odd places: %d", high, medium, #odd),
	}
	if isPlace and not byService.ServerScriptService then
		table.insert(L, "NOTE: no ServerScriptService scripts in this file: server code may be missing, so it can't be checked.")
	end
	if empty > scripts * 0.3 then table.insert(L, "NOTE: many scripts are empty (often not decompiled): those can't be checked.") end
	table.insert(L, "")
	for _, f in findings do
		table.insert(L, (f.severity == 3 and "HIGH  " or f.severity == 2 and "MED   " or "low   ") .. f.text)
	end
	if #odd > 0 then
		table.insert(L, "")
		table.insert(L, "SCRIPTS IN ODD PLACES:")
		for _, o in odd do table.insert(L, "  " .. o) end
	end
	return { scripts = scripts, high = high, medium = medium, odd = odd, findings = findings, report = table.concat(L, "\n") }
end

return { scan = scan, stripComments = stripComments }
