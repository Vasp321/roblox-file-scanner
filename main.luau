-- lune run main.luau <place or model file> [report.txt]
local fs = require("@lune/fs")
local process = require("@lune/process")
local scanner = require("./scan")

local path, outPath = process.args[1], process.args[2]
if not path then
	print("usage: lune run main.luau <file.rbxl | .rbxlx | .rbxm | .rbxmx> [report.txt]")
	process.exit(2)
end
local result = scanner.scan(fs.readFile(path), path)
if outPath then
	fs.writeFile(outPath, result.report)
	print(string.format("%d scripts, %d high, %d medium. Report: %s", result.scripts, result.high, result.medium, outPath))
else
	print(result.report)
end
