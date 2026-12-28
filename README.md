# Roblox File Scanner

Checks a Roblox place or model file for backdoors and hidden code **before you open it in Studio**.
The file is read as data, so nothing inside it ever runs.

Free models, bought kits and "leaked" games often carry code that looks clean in Studio and only wakes up in a
live server. This lists every script worth reading, worst first.

## Use it

1. Install [Lune](https://github.com/lune-org/lune). With [Rokit](https://github.com/rojo-rbx/rokit), run `rokit install` in this folder.
2. Scan a file:

```
lune run main.luau "MyModel.rbxm"
lune run main.luau "MyGame.rbxl" report.txt
```

It reads `.rbxl`, `.rbxlx`, `.rbxm` and `.rbxmx`.

## What it finds

- **HIGH**: code that loads or runs other code (`require` by id, including ids kept in a variable, `loadstring`,
  `InsertService`, `HttpGet`, `getfenv`), web requests, numbers kept as attributes that could be an id to load,
  and server scripts hidden inside parts.
- **MED**: checks for Studio, the place id or certain players, scrambled text, kicks, teleports, data wipes.
- **low**: things that are usually fine but worth a look, like purchase prompts.
- Scripts kept in odd places.

## What it can't do

**A clean report does not mean a file is safe.**

- Code fetched while the game runs isn't in the file, so it can't be read.
- Files saved from live games usually have no server scripts.
- A determined author can still hide a call in ways this doesn't know yet.

A HIGH line isn't proof of anything bad either: plenty of honest scripts use these calls. Read each one.

## Found something it misses?

Open an issue with the smallest script that gets past it, or add it to `CASES` in `tests.luau` and send a pull
request. Run the tests with `lune run tests.luau`.

## Licence

MIT
