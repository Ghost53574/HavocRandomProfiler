"""Utility helpers for the Havoc profile generator."""

import argparse
import datetime
import json
import math
import os
import random
import re
import socket
import sys
import uuid
from typing import Any, NoReturn

from faker import Faker

try:
    import netifaces
except ImportError:  # optional dependency
    netifaces = None  # type: ignore[assignment]

import mpp
from mpp.blocks import Block
from mpp.constants import (
    GLOBAL_OPTIONS,
    HTTP_BLOCKS,
    HTTP_CLIENT_STATEMENTS,
    HTTP_CONFIG_STATEMENTS,
    HTTP_OPTIONS,
    INVALID_BLOCK,
    INVALID_OPTION,
    POST_EX_OPTIONS,
    PROFILE_BLOCKS,
    STAGE_OPTIONS,
)
from mpp.options import Option
from mpp.statements import HeaderParameter

from .constants import (
    DEFAULT_MAX_PORT,
    DEFAULT_MIN_PORT,
    MAX_WEEKS,
    WINDOWS_DIR_ROOT,
    WINDOWS_DIR_SYSTEM32,
    WINDOWS_DIR_SYSWOW64,
    WINDOWS_SEP,
    Arch,
)

fake: Faker = Faker()

INFO = "\033[92m"
WARN = "\033[93m"
FAIL = "\033[91m"
ENDC = "\033[0m"

PROFILE_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "profiles"
)

if os.name == "nt":
    os.system("")  # enable ANSI/VT processing on Windows consoles


def str_to_bool(value: str) -> bool:
    """Convert a CLI string to a boolean."""
    if value.lower() in {"false", "f", "0", "no", "n"}:
        return False
    if value.lower() in {"true", "t", "1", "yes", "y"}:
        return True
    raise ValueError(f"{value} is not a valid boolean value")


def load_config(path: str | None) -> list[str] | None:
    """Read the JSON config file lines, exiting on read failure."""
    if not path:
        return None
    try:
        with open(path) as config_file:
            return config_file.readlines()
    except OSError as error:
        print_fail(f"Cannot read config file: {error}")


def get_interfaces() -> list[str]:
    """Return names of non-loopback network interfaces."""
    if netifaces:
        interfaces = netifaces.interfaces()
        if os.name == "nt":
            # Windows names adapters by GUID; loopback is filtered by IP
            return [i for i in interfaces if "loopback" not in i.lower()]
        return [
            i
            for i in interfaces
            if not i.lower().startswith(("lo", "veth", "docker", "br-"))
        ]
    return [socket.gethostname()]


def get_ip_address(interface: str) -> str | None:
    """Return the IPv4 address of an interface, or None."""
    if netifaces:
        try:
            addrs = netifaces.ifaddresses(interface) or {}
        except (ValueError, OSError):
            return None
        for addr in addrs.get(netifaces.AF_INET, []):
            return addr.get("addr")
    return None


def get_primary_ip() -> str:
    """Best-effort primary local IPv4 address."""
    for interface in get_interfaces():
        ip = get_ip_address(interface)
        if ip:
            return ip
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(("1.1.1.1", 80))
            return sock.getsockname()[0]
        finally:
            sock.close()
    except OSError:
        return "127.0.0.1"


def generate_dashost_pid() -> str:
    """Return a random dasHost-style pid string."""
    parts = uuid.uuid4().urn[9:].split("-")
    return (
        f"{parts[0]}-{parts[1]}-{parts[2]}{parts[3]}{parts[4]}"
        f"{random.choice(range(0, 9))}"
    )


def generate_dllhost_uuid() -> str:
    """Return a random GUID in braces."""
    return "{" + f"{uuid.uuid4().urn[9:]}" + "}"


# based on _ilove2pwn's named pipe template gist:
# https://gist.github.com/realoriginal/d9178c9b071707fec2d6de89a63e4709
def generate_pipename(
    pid: int | None = None, tid: int | None = None, proc: str | None = None
) -> str:
    """Generate a random named pipe name."""
    if not pid:
        pid = random.choice(range(2048, 9999))
    if not tid:
        tid = random.choice(range(3096, 8192))
    pipe_templates = {
        "winsock": "Winsock2\\\\\\\\CatalogChangeListener-$#-0",
        "mojo": f"mojo.{pid}.{tid}.####################",
        "crashpad": f"crashpad_{pid}_@@@@@@@@@@@@@@@@",
        "chromesync": f"chrome.sync.{pid}.{tid}.########",
        "guid": f"{generate_dllhost_uuid()}",
        "chrome": "chrome.#####.####.#########",
        "discord": "discord-ipc-##",
        "shellex": "ShellEx_#####",
        "tcppipe": "tcppipe.#####-#####-######",
        "ntsvcs": "netsvcs####",
        "trkwks": "trkwks####",
        "pshost": (
            f"PShost.##################.{pid}.DefaultAppDomain.powershell"
        ),
        "gecko": f"gecko.{pid}.{tid}.##################",
    }
    if proc and proc in pipe_templates:
        pipe_name = pipe_templates[proc]
    else:
        pipe_name = pipe_templates[random.choice(list(pipe_templates))]

    # generate a hex character
    for _ in re.findall(r"\$", pipe_name):
        pipe_name = re.sub(
            r"\$", f"{random.randint(0, 255):x}", pipe_name, count=1
        )

    # generate a new integer
    for _ in re.findall(r"#", pipe_name):
        pipe_name = re.sub(r"#", f"{random.randint(0, 9)}", pipe_name, count=1)

    # generate an uppercase character
    for _ in re.findall(r"@", pipe_name):
        pipe_name = re.sub(
            r"@", chr(random.randint(65, 90)), pipe_name, count=1
        )

    # generate a lowercase character
    for _ in re.findall(r"!", pipe_name):
        pipe_name = re.sub(
            r"!", chr(random.randint(97, 122)), pipe_name, count=1
        )

    return pipe_name


def generate_killdate() -> str:
    """Return a random kill date in the yaotl format."""
    now = datetime.datetime.now()
    killdate = fake.date_time_between_dates(
        datetime_start=now,
        datetime_end=now + datetime.timedelta(weeks=MAX_WEEKS),
    )
    return killdate.strftime("%Y-%m-%d %H:%M:%S")


def generate_endpoint() -> str:
    """Return a random single-segment endpoint path.

    Havoc routes external listeners on ``POST /:endpoint`` and matches the
    endpoint against the request URI exactly, so the value must be one
    path segment with no leading slash.
    """
    return uuid.uuid4().hex[:16]


def generate_magic_mz() -> str:
    """Return a random two byte MZ signature replacement."""
    return uuid.uuid4().hex[:2].upper()


def generate_workinghours(
    start: str | None = None, end: str | None = None
) -> str:
    """Return a working hours string in the yaotl format."""
    if not start:
        start = "0:00"
    if not end:
        end = "23:59"
    return f"{start}-{end}"


def get_random_port(
    port: int | None = None,
    min_port: int | None = None,
    max_port: int | None = None,
) -> int:
    """Return a random port within the given range."""
    if port:
        return port
    min_port = min_port or DEFAULT_MIN_PORT
    max_port = max_port or DEFAULT_MAX_PORT
    return random.choice(range(min_port, max_port))


def load_profiles() -> tuple[list[str], dict[str, Any]]:
    """Load the built-in JSON traffic profiles.

    Returns:
        Tuple of (profile names, profile data keyed by name).
    """
    if not os.path.isdir(PROFILE_DIR):
        print_fail(f"Profile directory '{PROFILE_DIR}' does not exist")
    profile_data: dict[str, Any] = {}
    names: list[str] = []
    for entry in sorted(os.listdir(PROFILE_DIR)):
        path = os.path.join(PROFILE_DIR, entry)
        if not os.path.isfile(path):
            continue
        name = entry.split(".")[0]
        with open(path) as profile_file:
            profile_data[name] = json.loads(profile_file.read())
        names.append(name)
    return names, profile_data


def get_cs_profiles(path: str) -> dict[str, Any]:
    """Parse Cobalt Strike .profile files in a directory with mpp."""
    cs_profiles: dict[str, Any] = {}
    if not os.path.isdir(path):
        print_fail(f"CS profile path '{path}' is not a directory")
    for entry in os.listdir(path):
        if entry.endswith(".profile"):
            cs_path = os.path.join(path, entry)
            cs_profile = mpp.MalleableProfile(profile=cs_path)
            cs_profiles[cs_path] = cs_profile.profile
    return cs_profiles


def _windir_to_windows_path(spawn: str) -> str:
    """Convert a %windir% spawn path to an escaped Windows path."""
    parts = spawn.split("\\")
    if len(parts) > 4 and parts[0] == "%windir%":
        if parts[2] == "sysnative":
            directory = WINDOWS_DIR_SYSTEM32
        elif parts[2] == "syswow64":
            directory = WINDOWS_DIR_SYSWOW64
        else:
            return spawn
        return f"{WINDOWS_DIR_ROOT}{directory}{WINDOWS_SEP}{parts[4]}"
    return spawn


def load_traffic_profiles(
    args: argparse.Namespace,
) -> tuple[list[str], dict[str, Any]]:
    """Load traffic profiles from a CS directory or the built-in ones."""
    if args.read is not None:
        loaded_profiles = get_cs_profiles(args.read)
        profiles_data = {}
        names = []
        for path, cs_profile in loaded_profiles.items():
            name = path.split("/")[-1]
            profiles_data[name] = parse_cs_profile(cs_profile, "any")
            names.append(name)
        return names, profiles_data
    return load_profiles()


def parse_arch(arch_arg: str | None) -> Arch | None:
    """Convert the CLI arch string to an Arch member."""
    if arch_arg is None:
        return None
    arch_arg = arch_arg.lower()
    if arch_arg == "x86_64":
        return Arch.X86_64
    if arch_arg == "x64":
        return Arch.X64
    if arch_arg == "x86":
        return Arch.X86
    print_fail(
        f"Unknown architecture '{arch_arg}'" " (expected x86, x64 or x86_64)"
    )


def parse_port_range(mports: str) -> tuple[int, int]:
    """Parse the min/max port range argument."""
    try:
        ports = [int(p) for p in mports.split(",") if p.strip()]
        min_port = ports[0] if len(ports) > 0 else 1024
        max_port = ports[1] if len(ports) > 1 else 65534
        if min_port >= max_port:
            raise ValueError("min port >= max port")
    except ValueError:
        print_warn(f"Invalid port range '{mports}', using 1024-65534")
        min_port = 1024
        max_port = 65534
    return min_port, max_port


def list_profiles(profiles: list[str]) -> None:
    """Print the supported traffic profiles."""
    for profile in profiles:
        print_good(f"Profile: {profile}")


def parse_cs_profile(
    profile: dict[str, Any], verb: str = "any"
) -> dict[str, Any]:
    """Parse an mpp Cobalt Strike profile into the standard profile dict.

    Block/option/statement classification is driven by mpp.constants so the
    extraction stays aligned with the mpp grammar.
    """
    sleep: int | None = None
    jitter: int | None = None
    user_agent: str | None = None
    pipename: str | None = None
    spawnx86: str | None = None
    spawnx64: str | None = None
    magic_mz_x64: str | None = None
    magic_mz_x86: str | None = None

    config_uris: list[str] = []
    config_headers: list[str] = []
    server_uris: list[str] = []
    client_headers: list[str] = []
    server_headers: list[str] = []

    def header_value(statement: Any) -> str:
        """Render a header statement as 'Key: Value'."""
        if statement.value:
            return f"{statement.key}: {statement.value}"
        return statement.key

    for obj in profile.values():
        if isinstance(obj, Option):
            if obj.option in GLOBAL_OPTIONS:
                if obj.option == "sleeptime":
                    sleep = math.floor(int(obj.value) / 1000)
                elif obj.option == "jitter":
                    jitter = int(obj.value)
                elif obj.option == "useragent":
                    user_agent = obj.value
                elif obj.option == "pipename":
                    pipename = obj.value
            elif obj.option in POST_EX_OPTIONS:
                # some profiles set post-ex options at the top level
                if obj.option == "spawnto_x86":
                    spawnx86 = obj.value
                elif obj.option == "spawnto_x64":
                    spawnx64 = obj.value
                elif obj.option == "pipename" and not pipename:
                    pipename = obj.value
            else:
                print_warn(
                    f"Ignoring unknown global option '{obj.option}'"
                    f" ({INVALID_OPTION})"
                )

        elif isinstance(obj, Block):
            name = obj.name
            data = obj.data

            if name not in PROFILE_BLOCKS:
                print_warn(
                    f"Ignoring unknown profile block '{name}'"
                    f" ({INVALID_BLOCK})"
                )
                continue

            if name == "http-config":
                for item in data:
                    if (
                        isinstance(item, HeaderParameter)
                        and item.statement in HTTP_CONFIG_STATEMENTS
                    ):
                        config_headers.append(header_value(item))
            elif name in ("http-get", "http-post"):
                if verb != "any" and verb not in name:
                    continue
                for item in data:
                    if (
                        isinstance(item, Option)
                        and item.option in HTTP_OPTIONS
                    ):
                        if item.option == "uri":
                            server_uris.extend(
                                v for v in item.value.split(" ") if v
                            )
                    elif isinstance(item, Block) and item.name in HTTP_BLOCKS:
                        headers: list[str] = []
                        for statement in item.data:
                            if not isinstance(statement, HeaderParameter):
                                continue
                            statement_name = statement.statement
                            if statement_name != "header":
                                continue
                            if statement_name not in HTTP_CLIENT_STATEMENTS:
                                continue
                            headers.append(header_value(statement))
                        if item.name == "client":
                            client_headers.extend(headers)
                        else:
                            server_headers.extend(headers)
            elif name == "stage":
                for item in data:
                    if (
                        isinstance(item, Option)
                        and item.option in STAGE_OPTIONS
                    ):
                        if item.option == "magic_mz_x64":
                            magic_mz_x64 = item.value
                        elif item.option == "magic_mz_x86":
                            magic_mz_x86 = item.value
            elif name == "post-ex":
                for item in data:
                    if (
                        isinstance(item, Option)
                        and item.option in POST_EX_OPTIONS
                    ):
                        if item.option == "spawnto_x86" and not spawnx86:
                            spawnx86 = item.value
                        elif item.option == "spawnto_x64" and not spawnx64:
                            spawnx64 = item.value
                        elif item.option == "pipename" and not pipename:
                            pipename = item.value

    if pipename and pipename.endswith("\\\\"):
        pipename = pipename[:-2]

    def _clean(entries: list[Any]) -> list[str]:
        cleaned: list[str] = []
        for entry in entries:
            cleaned_entry = str(entry).replace("\\", "")
            if cleaned_entry.count("'") > 1 and '"' not in cleaned_entry:
                cleaned_entry = cleaned_entry.replace("'", '"')
            if cleaned_entry not in cleaned:
                cleaned.append(cleaned_entry)
        return cleaned

    if spawnx86:
        spawnx86 = _windir_to_windows_path(spawnx86)
    if spawnx64:
        spawnx64 = _windir_to_windows_path(spawnx64)

    return {
        "Request": _clean(config_uris + server_uris),
        "Response": _clean(config_headers + server_headers),
        "Headers": _clean(config_headers + client_headers),
        "User Agent": user_agent,
        "Pipename": pipename,
        "Sleep": str(sleep) if sleep is not None else None,
        "Jitter": str(jitter) if jitter is not None else None,
        "Spawnx86": spawnx86,
        "Spawnx64": spawnx64,
        "MagicMzX64": magic_mz_x64,
        "MagicMzX86": magic_mz_x86,
    }


def print_good(message: str) -> None:
    """Print a green success message."""
    print(f"{INFO}[+] {message}{ENDC}")


def print_warn(message: str) -> None:
    """Print a yellow warning message."""
    print(f"{WARN}[!] {message}{ENDC}")


def print_fail(message: str) -> NoReturn:
    """Print a red failure message and exit."""
    print(f"{FAIL}[x] {message}{ENDC}")
    sys.exit(1)
