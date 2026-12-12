# HavocRandomProfiler

A python3 tool that generates profiles for the Havoc C2 Framework.

Six built-in traffic profiles (copied from
https://github.com/xx0hcd/Malleable-C2-Profiles as a base) can be used as
skeletons, and Cobalt Strike `.profile` files can be imported and converted
with `-r`.

The generator separates the parts of a profile so each block can be
randomized. Leave a config key out and the generator fills it with random
data; set it and your value wins. The generated output follows the upstream
Havoc profile schema (`teamserver/pkg/profile/config.go`).

## Install

Requires python 3.10+.

```bash
python3 -m venv venv
pip install -e .
```

Optional extras:

```bash
pip install -e '.[netifaces]'  # interface IP discovery for Hosts
pip install -e '.[dev]'        # flake8, isort, python-hcl2
```

## Usage

Generate a completely random profile:

```bash
HavocRandomProfiler -q -o profile.yaotl
```

Generate from a JSON config, overriding the traffic profile and hosts:

```bash
HavocRandomProfiler -c samples/config3.json -p chrome -o profile.yaotl
```

Import Cobalt Strike profiles from a directory:

```bash
HavocRandomProfiler -r /path/to/cs/profiles -p my.profile -o profile.yaotl
```

List the available traffic profiles:

```bash
HavocRandomProfiler -l
```

### Flags

| Flag | Description |
| --- | --- |
| `-c`, `--config` | JSON config file; omit for a completely random profile |
| `-r`, `--read` | Directory to read Cobalt Strike `.profile` files from |
| `-l`, `--list` | List supported traffic profiles |
| `-s`, `--sysnative` | Only use sysnative binaries for spawn to |
| `-a`, `--arch` | Architecture: `x86`, `x64` or `x86_64` |
| `-p`, `--profile` | Select a traffic profile (`any` for random, `none` for config only) |
| `-H`, `--host` | Listener bind host |
| `-S`, `--hosts` | Listener hosts, comma separated (`10.0.0.1,10.0.0.2`) |
| `-P`, `--port` | Listener port |
| `-M`, `--mports` | Min/max port range for randomization (`1024,65534`) |
| `-o`, `--outfile` | Output file; prints to stdout when omitted |
| `-q`, `--quiet` | Do not show the banner |
| `-L`, `--listeners` | Reserved — accepted but not implemented yet |
| `-E`, `--evasion` | Reserved — accepted but not implemented yet |

## JSON config

Every key is optional; anything missing is randomized. Sample configs live in
`samples/`.

| Key | Description |
| --- | --- |
| `ts_host`, `ts_port` | Teamserver bind address and port |
| `compiler_x64`, `compiler_x86`, `assembler` | Build tool paths |
| `users` | Operator list: `[{"name": "password"}]` |
| `listeners` | List of `http` / `smb` / `external` listener blocks |
| `service` | `{"endpoint": ..., "password": ...}` service block |
| `webhook` | `{"discord": {"url", "avatar_url", "user"}}` block |
| `demon` | Demon block (see below) |

HTTP listener keys: `name`, `hosts`, `bind`, `port`, `secure`, `rotation`,
`user_agent`, `headers`, `urls`, `method`, `host_header`, `killswitch`,
`workinghours`, `cert` (`cert`/`key`), `proxy` (`host`/`port`/`user`/`pass`),
`response` (`headers`).

SMB listener keys: `name`, `pipename`, `killdate`, `workinghours`.
External listener keys: `name`, `endpoint`.

Demon keys: `sleep`, `jitter`, `trustxforwardedfor`, `sleeptechnique`,
`indirectsyscall`, `stackduplication`, `proxyloading`, `amsietwpatching`,
`dotnetnamepipe`, `injection` (`spawn32`, `spawn64`) and `binary`
(`header` with `magicmzx64`, `magicmzx86`, `compile_time`, `image_size_x64`,
`image_size_x86`, plus `replace_strings_x64` / `replace_strings_x86` maps).

`injection.alloc` and `injection.execute` are accepted for config
compatibility but omitted from the output — they are not part of the Havoc
profile schema.

## Development

```bash
pip install -e '.[dev]'
python -m flake8 HavocRandomProfiler.py modules/
python -m ruff check HavocRandomProfiler.py modules/
python -m black --check HavocRandomProfiler.py modules/
python -m mypy HavocRandomProfiler.py modules/
python -m pyright HavocRandomProfiler.py modules/
```

## Disclaimer

As always I am not responsible for anything done by this script or anyone
using this script. Ultimately this is just a script that generates profiles,
which is just text. So don't shoot the messenger.

Thank you to C5Spider for the cool logo design that I turned into ICE styled
text.

Have fun!
