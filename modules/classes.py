"""Profile block classes for the Havoc yaotl profile."""

import ipaddress
import os
import random
from typing import Any

from . import util
from .constants import (
    ALL_INTERFACES,
    DEFAULT_ASSEMBLER,
    DEFAULT_COMPILER_X64,
    DEFAULT_COMPILER_X86,
    DEFAULT_HEADERS,
    DEFAULT_PIPENAMES,
    DEFAULT_PORT,
    DEFAULT_SPAWNTO_ALL,
    DEFAULT_SPAWNTO_ONLY_SYSNATIVE,
    DEFAULT_SPAWNTO_OPSEC,
    DEFAULT_USER_AGENT,
    SEARCH_PATH,
    WINDOWS_DIR_ROOT,
    WINDOWS_DIR_SYSTEM32,
    WINDOWS_DIR_SYSWOW64,
    WINDOWS_SEP,
    Arch,
)

fake = util.fake


def havoc_bool(value: object) -> str:
    """Map mixed config/profile values to a Havoc yaotl bool literal."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return "true" if value else "false"
    text = str(value).strip().lower()
    if text in ("", "false", "0", "no", "n", "off", "none"):
        return "false"
    return "true"


class Base:
    """Shared helpers for profile blocks."""

    def find(
        self, name: str, paths: str | list[str] | None = None
    ) -> str | None:
        """Find an executable on the given paths or the system PATH."""
        if paths:
            search_paths = [paths] if isinstance(paths, str) else paths
        else:
            search_paths = SEARCH_PATH.split(os.pathsep)
        candidates = [name]
        if os.name == "nt" and not name.lower().endswith(".exe"):
            candidates.append(name + ".exe")
        for path in search_paths:
            if not path:
                continue
            for candidate in candidates:
                full = os.path.join(path, candidate)
                if os.path.isfile(full):
                    return full
        return None


class Build(Base):
    """Teamserver build tools block."""

    def __init__(
        self,
        compiler_64: str | None = None,
        compiler_86: str | None = None,
        compiler_nasm: str | None = None,
    ) -> None:
        self.compiler_64 = compiler_64 or self.find(DEFAULT_COMPILER_X64)
        if not self.compiler_64:
            util.print_warn(
                f"Cannot find {DEFAULT_COMPILER_X64},"
                " using bare command name"
            )
            self.compiler_64 = DEFAULT_COMPILER_X64
        self.compiler_86 = compiler_86 or self.find(DEFAULT_COMPILER_X86)
        if not self.compiler_86:
            util.print_warn(
                f"Cannot find {DEFAULT_COMPILER_X86},"
                " using bare command name"
            )
            self.compiler_86 = DEFAULT_COMPILER_X86
        self.compiler_nasm = compiler_nasm or self.find(DEFAULT_ASSEMBLER)
        if not self.compiler_nasm:
            util.print_warn(
                f"Cannot find {DEFAULT_ASSEMBLER}," " using bare command name"
            )
            self.compiler_nasm = DEFAULT_ASSEMBLER

    def to_dict(self) -> dict[str, Any]:
        template: dict[str, Any] = {}
        if self.compiler_64:
            template["Compiler64"] = self.compiler_64
        if self.compiler_86:
            template["Compiler86"] = self.compiler_86
        if self.compiler_nasm:
            template["Nasm"] = self.compiler_nasm
        return template


class Teamserver(Base):
    """Teamserver block."""

    def __init__(
        self,
        host: str | None = None,
        port: int | None = None,
        build: Build | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.build: Build | None = None
        if not host or not port:
            self.host = ALL_INTERFACES
            self.port = DEFAULT_PORT
        if build:
            self.build = build

    def to_dict(self) -> dict[str, Any]:
        template: dict[str, Any] = {}
        if self.host:
            try:
                ipaddress.ip_address(self.host)
            except ValueError:
                util.print_warn(
                    f"Teamserver host '{self.host}' is not an IP"
                    " address (hostname)"
                )
            template["Host"] = self.host
        if self.port and 1 < self.port < 65535:
            template["Port"] = self.port
        if self.build:
            template["Build"] = self.build.to_dict()
        return template


class Operators(Base):
    """Operators block."""

    def __init__(self) -> None:
        self.users: dict[str, str] = {}

    def add_user(self, username: str, password: str) -> None:
        """Add an operator with a plaintext password."""
        if username and password:
            self.users[username] = password

    def to_dict(self) -> dict[str, Any]:
        template: dict[str, Any] = {}
        if not self.users:
            util.print_fail("No users in Operator block")
        for username, password in self.users.items():
            template[username] = {"Password": password}
        return template


class Cert(Base):
    """Listener certificate block."""

    def __init__(self, cert_path: str, key_path: str) -> None:
        if os.path.isfile(cert_path):
            self.cert_path = cert_path
        else:
            util.print_fail("Certificate path does not exist")
        if os.path.isfile(key_path):
            self.key_path = key_path
        else:
            util.print_fail("Key path does not exist")

    def to_dict(self) -> dict[str, Any]:
        return {"Cert": self.cert_path, "Key": self.key_path}


class Proxy(Base):
    """Listener proxy block."""

    def __init__(
        self,
        host: str,
        port: int,
        username: str | None = None,
        password: str | None = None,
        proxy_type: str = "http",
    ) -> None:
        self.type = proxy_type
        self.host = host
        self.port = port
        self.username: str | None = None
        self.password: str | None = None
        if username and password:
            self.username = username
            self.password = password

    def to_dict(self) -> dict[str, Any]:
        template: dict[str, Any] = {
            "Type": self.type,
            "Host": self.host,
            "Port": self.port,
        }
        if self.username and self.password:
            template["Username"] = self.username
            template["Password"] = self.password
        return template


class Response(Base):
    """Listener response headers block."""

    def __init__(self, headers: list[str] | dict[str, Any] | None) -> None:
        values: list[str] = []
        if isinstance(headers, dict):
            values = headers.get("Headers") or headers.get("headers") or []
        elif headers:
            values = headers
        self.headers = values

    def to_dict(self) -> dict[str, Any]:
        return {"Headers": list(self.headers)}


class HttpListener(Base):
    """HTTP/HTTPS listener block."""

    HOST_ROTATION_TYPES = ("random", "round-robin")

    def __init__(
        self,
        name: str,
        hosts: list[str],
        port: str | int,
        host_bind: str,
        kill_date: str | None = None,
        working_hours: str | None = None,
        secure: str | None = None,
        host_rotation: str | None = None,
        user_agent: str | None = None,
        headers: list[str] | None = None,
        urls: list[str] | None = None,
        method: str | None = None,
        host_header: str | None = None,
        cert: Cert | None = None,
        proxy: Proxy | None = None,
        response: Response | list[str] | dict[str, Any] | None = None,
    ) -> None:
        self.name = name
        self.hosts = hosts
        self.port = port
        self.host_bind = host_bind
        self.method = method
        self.host_header = host_header
        if host_rotation in self.HOST_ROTATION_TYPES:
            self.host_rotation = host_rotation
        else:
            self.host_rotation = "round-robin"
        self.user_agent = user_agent or DEFAULT_USER_AGENT
        self.headers: list[str] = headers or ["Content-type: */*"]
        self.urls: list[str] = urls or ["/"]
        self.secure = "true" if str(secure).lower() == "true" else "false"
        self.kill_date = kill_date or util.generate_killdate()
        self.working_hours = working_hours or util.generate_workinghours()
        self.cert = cert
        self.proxy = proxy
        self.response: Response | list[str] | dict[str, Any] = (
            response or Response(DEFAULT_HEADERS)
        )

    def to_dict(self) -> dict[str, Any]:
        template: dict[str, Any] = {
            "Name": self.name,
            "PortBind": self.port,
            "Hosts": self.hosts,
            "HostBind": self.host_bind,
            "KillDate": self.kill_date,
            "WorkingHours": self.working_hours,
            "HostRotation": self.host_rotation,
            "Secure": self.secure,
            "UserAgent": self.user_agent,
            "Urls": self.urls,
            "Headers": self.headers,
        }
        if self.method:
            template["Method"] = self.method
        if self.host_header:
            template["HostHeader"] = self.host_header
        if self.cert:
            template["Cert"] = self.cert.to_dict()
        if self.proxy:
            template["Proxy"] = self.proxy.to_dict()
        if self.response:
            response = self.response
            if not isinstance(response, Response):
                response = Response(response)
            template["Response"] = response.to_dict()
        return template


class SmbListener(Base):
    """SMB pivot listener block."""

    def __init__(
        self,
        name: str | None = None,
        pipename: str | None = None,
        kill_date: str | None = None,
        working_hours: str | None = None,
    ) -> None:
        self.name = name or str(fake.name()).split(" ")[1]
        self.pipename = pipename or util.generate_pipename(
            proc=random.choice(DEFAULT_PIPENAMES)
        )
        if not self.pipename:
            util.print_fail("Failed to generate pipename")
        self.kill_date = kill_date
        self.working_hours = working_hours

    def to_dict(self) -> dict[str, Any]:
        template: dict[str, Any] = {
            "Name": self.name,
            "Pipename": self.pipename,
        }
        if self.kill_date:
            template["KillDate"] = self.kill_date
        if self.working_hours:
            template["WorkingHours"] = self.working_hours
        return template


class ExternalListener(Base):
    """External listener block."""

    def __init__(self, name: str, endpoint: str) -> None:
        self.name = name
        self.endpoint = endpoint

    def to_dict(self) -> dict[str, Any]:
        return {"Name": self.name, "Endpoint": self.endpoint}


class Listeners(Base):
    """Listeners block."""

    def __init__(self) -> None:
        self.http_listeners: list[dict[str, Any]] = []
        self.smb_listeners: list[dict[str, Any]] = []
        self.ext_listeners: list[dict[str, Any]] = []

    def add_http_listener(self, listener: HttpListener) -> None:
        """Add an HTTP listener block."""
        self.http_listeners.append(listener.to_dict())

    def add_smb_listener(self, listener: SmbListener) -> None:
        """Add an SMB listener block."""
        self.smb_listeners.append(listener.to_dict())

    def add_external_listener(self, listener: ExternalListener) -> None:
        """Add an external listener block."""
        self.ext_listeners.append(listener.to_dict())

    def to_dict(self) -> list[dict[str, Any]]:
        listeners: list[dict[str, Any]] = []
        for listener in self.http_listeners:
            listeners.append({"Http": listener})
        for listener in self.smb_listeners:
            listeners.append({"Smb": listener})
        for listener in self.ext_listeners:
            listeners.append({"External": listener})
        return listeners


class Header(Base):
    """Binary header block."""

    def __init__(
        self,
        magic_mz_x64: str | None = None,
        magic_mz_x86: str | None = None,
        compile_time: str | None = None,
        image_size_x64: int | None = None,
        image_size_x86: int | None = None,
    ) -> None:
        self.magic_mz_x64 = magic_mz_x64
        self.magic_mz_x86 = magic_mz_x86
        self.compile_time = compile_time
        self.image_size_x64 = image_size_x64
        self.image_size_x86 = image_size_x86

    def to_dict(self) -> dict[str, Any]:
        template: dict[str, Any] = {}
        if self.magic_mz_x64:
            template["MagicMz-x64"] = self.magic_mz_x64
        if self.magic_mz_x86:
            template["MagicMz-x86"] = self.magic_mz_x86
        if self.compile_time:
            template["CompileTime"] = self.compile_time
        if self.image_size_x64:
            template["ImageSize-x64"] = self.image_size_x64
        if self.image_size_x86:
            template["ImageSize-x86"] = self.image_size_x86
        return template


class Binary(Base):
    """Demon binary block."""

    def __init__(
        self,
        header: Header | None = None,
        replace_strings_x64: dict[str, str] | None = None,
        replace_strings_x86: dict[str, str] | None = None,
    ) -> None:
        self.header = header
        self.replace_strings_x64 = replace_strings_x64
        self.replace_strings_x86 = replace_strings_x86

    def to_dict(self) -> dict[str, Any]:
        template: dict[str, Any] = {}
        if self.header:
            template["Header"] = self.header.to_dict()
        if self.replace_strings_x64:
            template["ReplaceStrings-x64"] = self.replace_strings_x64
        if self.replace_strings_x86:
            template["ReplaceStrings-x86"] = self.replace_strings_x86
        return template


class Injection(Base):
    """Demon injection block."""

    def __init__(
        self,
        spawn_x64: str | None = None,
        spawn_x86: str | None = None,
        arch: Arch | None = Arch.X64,
        sysnative: bool = False,
    ) -> None:
        self.sysnative_binary: str | None = None
        self.syswow_binary: str | None = None
        self.spawn_x64: str | None
        self.spawn_x86: str | None

        if arch == Arch.X86_64:
            self.syswow_binary = self.random_spawn(Arch.X86_64)
            self.sysnative_binary = self.random_spawn(Arch.X64)
        elif arch == Arch.X64:
            self.sysnative_binary = self.random_spawn(Arch.X64)
        else:
            self.sysnative_binary = self.random_spawn(Arch.X86)

        if spawn_x64:
            self.spawn_x64 = spawn_x64
        elif not sysnative and arch == Arch.X86_64:
            self.spawn_x64 = self.syswow_binary
        else:
            self.spawn_x64 = self.sysnative_binary

        if spawn_x86:
            self.spawn_x86 = spawn_x86
        elif not sysnative and arch == Arch.X86_64:
            self.spawn_x86 = self.syswow_binary
        else:
            self.spawn_x86 = self.sysnative_binary

    def random_spawn(self, arch: Arch) -> str | None:
        """Return a random OPSEC spawn-to path for the architecture."""
        if arch in (Arch.X64, Arch.X86):
            windows_dir = (
                f"{WINDOWS_DIR_ROOT}{WINDOWS_DIR_SYSTEM32}{WINDOWS_SEP}"
            )
        elif arch == Arch.X86_64:
            windows_dir = (
                f"{WINDOWS_DIR_ROOT}{WINDOWS_DIR_SYSWOW64}{WINDOWS_SEP}"
            )
        else:
            return None

        if arch == Arch.X86_64:
            prog = random.choice(DEFAULT_SPAWNTO_ALL)
        else:
            prog = random.choice(DEFAULT_SPAWNTO_ONLY_SYSNATIVE)

        spawn_to = f"{windows_dir}{DEFAULT_SPAWNTO_OPSEC[prog]}"
        if prog == "dashost":
            spawn_to = f"{spawn_to}{util.generate_dashost_pid()}"
        elif prog == "dllhost":
            spawn_to = f"{spawn_to}{util.generate_dllhost_uuid()}"
        return spawn_to

    def to_dict(self) -> dict[str, Any]:
        return {"Spawn64": self.spawn_x64, "Spawn32": self.spawn_x86}


class Demon(Base):
    """Demon configuration block."""

    SLEEP_TECHNIQUES = ("WaitForSingleObject", "Foliage", "Ekko")

    def __init__(
        self,
        sleep: int | None = None,
        jitter: int | None = None,
        trust_x_forwarded_for: str | bool | None = None,
        sleep_technique: str | None = None,
        indirect_syscall: str | bool | None = None,
        stack_duplication: str | bool | None = None,
        proxy_loading: str | None = None,
        amsi_etw_patching: str | None = None,
        dotnet_name_pipe: str | None = None,
        binary: Binary | None = None,
        injection: Injection | None = None,
    ) -> None:
        self.sleep = sleep or 10
        self.jitter = jitter or 15
        self.trust_x_forwarded_for = trust_x_forwarded_for
        self.sleep_technique: str | None = None
        self.indirect_syscall = indirect_syscall
        self.stack_duplication = stack_duplication
        self.proxy_loading = proxy_loading
        self.amsi_etw_patching = amsi_etw_patching
        self.dotnet_name_pipe = dotnet_name_pipe
        self.binary = binary
        if sleep_technique in self.SLEEP_TECHNIQUES:
            self.sleep_technique = sleep_technique
        elif sleep_technique:
            self.sleep_technique = "WaitForSingleObject"
        self.injection = injection or Injection(None, None)

    def to_dict(self) -> dict[str, Any]:
        template: dict[str, Any] = {
            "Sleep": self.sleep,
            "Jitter": self.jitter,
        }
        if self.trust_x_forwarded_for:
            template["TrustXForwardedFor"] = havoc_bool(
                self.trust_x_forwarded_for
            )
        if self.sleep_technique:
            template["SleepTechnique"] = self.sleep_technique
        if self.indirect_syscall is not None:
            template["IndirectSyscall"] = havoc_bool(self.indirect_syscall)
        if self.stack_duplication is not None:
            template["StackDuplication"] = havoc_bool(self.stack_duplication)
        if self.proxy_loading:
            template["ProxyLoading"] = self.proxy_loading
        if self.amsi_etw_patching:
            template["AmsiEtwPatching"] = self.amsi_etw_patching
        if self.dotnet_name_pipe:
            template["DotNetNamePipe"] = self.dotnet_name_pipe
        if self.binary:
            template["Binary"] = self.binary.to_dict()
        if self.injection:
            template["Injection"] = self.injection.to_dict()
        return template


class Service(Base):
    """Service block."""

    def __init__(self, endpoint: str, password: str) -> None:
        if endpoint and password:
            self.endpoint = endpoint
            self.password = password

    def to_dict(self) -> dict[str, Any]:
        return {"Endpoint": self.endpoint, "Password": self.password}


class WebHook(Base):
    """WebHook block."""

    def __init__(
        self,
        url: str,
        avatar_url: str | None = None,
        username: str | None = None,
    ) -> None:
        self.url = url
        self.avatar_url = avatar_url
        self.username = username

    def to_dict(self) -> dict[str, Any]:
        template: dict[str, Any] = {
            "Discord": {"Url": self.url},
        }
        if self.avatar_url:
            template["Discord"]["AvatarUrl"] = self.avatar_url
        if self.username:
            template["Discord"]["User"] = self.username
        return template
