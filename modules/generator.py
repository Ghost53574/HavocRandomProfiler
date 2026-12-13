"""Generate Havoc profiles from config, traffic profiles and randomness."""

import json
import random
from typing import Any

from . import util
from .classes import (
    Binary,
    Build,
    Cert,
    Demon,
    ExternalListener,
    Header,
    HttpListener,
    Injection,
    Listeners,
    Operators,
    Proxy,
    Response,
    Service,
    SmbListener,
    Teamserver,
    WebHook,
)
from .constants import (
    ALL_INTERFACES,
    DEFAULT_ASSEMBLER,
    DEFAULT_COMPILER_X64,
    DEFAULT_COMPILER_X86,
    DEFAULT_HEADERS,
    DEFAULT_HTTP_LISTENER_NAME,
    DEFAULT_HTTPS_LISTENER_NAME,
    DEFAULT_PIPENAMES,
    DEFAULT_PORT,
    DEFAULT_RESPONSE,
    DEFAULT_SMB_LISTENER_NAME,
    DEFAULT_URLS,
    DEFAULT_USER_AGENT,
    LOCALHOST,
    Arch,
)

fake = util.fake

# Ready-to-use default listeners, defined once at import time.
DEFAULT_LISTENER_HOST = util.get_primary_ip()

DEFAULT_HTTP_LISTENER = HttpListener(
    name=DEFAULT_HTTP_LISTENER_NAME,
    hosts=[DEFAULT_LISTENER_HOST],
    port="80",
    host_bind=DEFAULT_LISTENER_HOST,
    secure="false",
    user_agent=DEFAULT_USER_AGENT,
    headers=DEFAULT_HEADERS,
    urls=DEFAULT_URLS,
    response=DEFAULT_RESPONSE,
)

DEFAULT_HTTPS_LISTENER = HttpListener(
    name=DEFAULT_HTTPS_LISTENER_NAME,
    hosts=[DEFAULT_LISTENER_HOST],
    port="443",
    host_bind=DEFAULT_LISTENER_HOST,
    secure="true",
    user_agent=DEFAULT_USER_AGENT,
    headers=DEFAULT_HEADERS,
    urls=DEFAULT_URLS,
    response=DEFAULT_RESPONSE,
)

DEFAULT_SMB_LISTENER = SmbListener(DEFAULT_SMB_LISTENER_NAME)


def _profile_value(value: Any) -> Any:
    """Normalize a profile value: None or the string 'None' means unset."""
    if value is None or value == "None":
        return None
    return value


def _escape_spawn(value: Any) -> str:
    """Ensure a spawn path uses escaped backslashes for the yaotl string."""
    value = str(value)
    if "\\\\" in value:
        # already escaped (converted %windir% paths from the CS parser)
        return value
    return value.replace("\\", "\\\\")


def _split_hosts(hosts: Any) -> list[str]:
    """Split a comma separated host string into a list."""
    return [host for host in str(hosts).split(",") if host]


class Generator:
    """Assemble the top-level profile blocks."""

    def __init__(
        self,
        teamserver: Teamserver | None = None,
        operators: Operators | None = None,
        listeners: Listeners | None = None,
        demon: Demon | None = None,
        service: Service | None = None,
        webhook: WebHook | None = None,
    ) -> None:
        self.service: Service | None = None
        self.webhook: WebHook | None = None

        if teamserver is not None:
            self.teamserver = teamserver
        else:
            util.print_fail("Need a teamserver config")
        if operators is not None:
            self.operators = operators
        else:
            util.print_fail("Need at least one operator config")
        if listeners is not None:
            self.listeners = listeners
        else:
            util.print_fail("Need a listener config")
        if demon is not None:
            self.demon = demon
        else:
            util.print_fail("Need a demon config")
        if service is not None:
            self.service = service
        else:
            util.print_warn("Not using a service config")
        if webhook is not None:
            self.webhook = webhook

    def to_dict(self) -> dict[str, Any]:
        """Return the assembled profile blocks as a dict."""
        template: dict[str, Any] = {
            "Teamserver": self.teamserver.to_dict(),
            "Operators": self.operators.to_dict(),
            "Listeners": self.listeners.to_dict(),
            "Demon": self.demon.to_dict(),
        }
        if self.service:
            template["Service"] = self.service.to_dict()
        if self.webhook:
            template["WebHook"] = self.webhook.to_dict()
        return template


class Profile:
    """Build a complete Havoc profile."""

    def __init__(
        self,
        quiet: bool,
        profile_names: list[str],
        profiles: dict[str, Any],
        profile: str | None = None,
        config: list[str] | None = None,
        sysnative: bool = False,
        evasion: bool = False,
        min_port: int | None = None,
        max_port: int | None = None,
        host: str | None = None,
        port: str | None = None,
        hosts: str | None = None,
        arch: Arch | None = None,
        extra_listeners: str | None = None,
    ) -> None:
        self.quiet = quiet
        self.sysnative = sysnative
        self.arch = arch
        self.host = host
        self.port = port
        self.hosts = hosts
        # reserved for future use
        self.evasion = evasion

        if not quiet:
            util.print_good("Generating profile")

        self.config: dict[str, Any] = {}
        if config:
            try:
                self.config = json.loads("".join(config))
            except json.JSONDecodeError as error:
                util.print_fail(f"Invalid JSON config: {error}")

        profile_data = self._select_profile(profile_names, profiles, profile)
        teamserver = self._build_teamserver(min_port, max_port)
        operators = self._build_operators()
        listeners = self._build_listeners(profile_data)
        service = self._build_service()
        webhook = self._build_webhook()
        demon = self._build_demon(profile_data)

        self.generator = Generator(
            teamserver=teamserver,
            operators=operators,
            listeners=listeners,
            demon=demon,
            service=service,
            webhook=webhook,
        )
        if not quiet:
            util.print_good("Generator complete")

    def to_dict(self) -> dict[str, Any]:
        """Return the complete profile as a dict."""
        return self.generator.to_dict()

    def _select_profile(
        self,
        profile_names: list[str],
        profiles: dict[str, Any],
        profile: str | None,
    ) -> dict[str, Any] | None:
        """Select and return the traffic profile data to use."""
        if not profile or profile == "any":
            selected = random.choice(profile_names) if profile_names else None
        elif profile == "none":
            selected = None
        else:
            selected = profile

        if selected and selected in profiles:
            return profiles[selected]
        if selected:
            util.print_fail(
                f"Profile '{selected}' not found."
                " Use -l to list available profiles"
            )
        util.print_warn("No profile selected, using config data")
        return None

    def _build_teamserver(
        self, min_port: int | None, max_port: int | None
    ) -> Teamserver:
        """Build the teamserver block."""
        teamserver_host = self.config.get("ts_host")
        teamserver_port = self.config.get("ts_port")
        compiler_x64 = self.config.get("compiler_x64")
        compiler_x86 = self.config.get("compiler_x86")
        assembler = self.config.get("assembler")

        if not self.config:
            teamserver_host = LOCALHOST
            teamserver_port = util.get_random_port(
                min_port=min_port, max_port=max_port
            )

        teamserver_host = teamserver_host or LOCALHOST
        teamserver_port = teamserver_port or DEFAULT_PORT
        compiler_x64 = compiler_x64 or DEFAULT_COMPILER_X64
        compiler_x86 = compiler_x86 or DEFAULT_COMPILER_X86
        assembler = assembler or DEFAULT_ASSEMBLER

        build = Build(compiler_x64, compiler_x86, assembler)
        teamserver = Teamserver(teamserver_host, teamserver_port, build)
        if not self.quiet:
            util.print_good("Teamserver built")
        return teamserver

    def _build_operators(self) -> Operators:
        """Build the operators block."""
        operators = Operators()
        operator_block = self.config.get("users")
        if not operator_block:
            operators.add_user(fake.user_name(), fake.password())
        else:
            for operator in operator_block:
                for username, password in dict(operator).items():
                    operators.add_user(username, password)
        if not self.quiet:
            util.print_good("Generated Operators")
        return operators

    def _random_hosts(self, host: str | None) -> list[str]:
        """Return fake hosts plus the local interface IPs."""
        hosts = []
        for _ in range(random.choice(range(1, 20))):
            hosts.append(fake.ipv4())
        if host == ALL_INTERFACES:
            for interface in util.get_interfaces():
                ip = util.get_ip_address(interface)
                if ip and not ip.startswith("127."):
                    hosts.append(ip)
        elif host:
            hosts.append(host)
        return hosts

    def _build_listeners(
        self, profile_data: dict[str, Any] | None
    ) -> Listeners:
        """Build the listeners block."""
        listeners = Listeners()
        listeners_block = self.config.get("listeners")
        data = profile_data or {}
        profile_headers = data.get("Headers")
        profile_request = data.get("Request")
        profile_response = data.get("Response")

        if not listeners_block:
            return self._build_default_listeners(data)

        for listener in listeners_block:
            for listener_type in listener:
                listener_data = listener[listener_type]
                listener_name = listener_data.get("name")
                if not listener_name:
                    listener_name = fake.user_name()

                if listener_type == "http":
                    listener_hosts = listener_data.get("hosts")
                    if self.hosts:
                        listener_hosts = _split_hosts(self.hosts)
                    elif not listener_hosts:
                        listener_hosts = self._random_hosts(
                            self.host or ALL_INTERFACES
                        )

                    listener_bind = listener_data.get("bind")
                    if self.host:
                        listener_bind = self.host
                    elif not listener_bind:
                        listener_bind = ALL_INTERFACES

                    listener_port = listener_data.get("port")
                    if not listener_port:
                        listener_port = self.port or util.get_random_port()
                    listener_rotation = listener_data.get("rotation")
                    if not listener_rotation:
                        listener_rotation = random.choice(
                            ["random", "round-robin"]
                        )
                    listener_user_agent = (
                        listener_data.get("user_agent") or fake.user_agent()
                    )
                    listener_headers = listener_data.get("headers")
                    if profile_headers and not listener_headers:
                        listener_headers = profile_headers
                    listener_urls = listener_data.get("urls")
                    if profile_request and not listener_urls:
                        listener_urls = profile_request
                    listener_secure = listener_data.get("secure")
                    if not listener_secure:
                        listener_secure = random.choice(["true", "false"])
                    listener_kill_date = (
                        listener_data.get("killswitch")
                        or util.generate_killdate()
                    )
                    listener_working_hours = (
                        listener_data.get("workinghours")
                        or util.generate_workinghours()
                    )
                    listener_method = listener_data.get("method")
                    listener_host_header = listener_data.get("host_header")

                    listener_cert: Cert | None = None
                    cert_config = listener_data.get("cert")
                    if cert_config is not None:
                        cert_path = cert_config.get("cert")
                        key_path = cert_config.get("key")
                        if cert_path and key_path:
                            listener_cert = Cert(cert_path, key_path)
                        else:
                            util.print_warn(
                                "Skipping cert block: no cert/key paths"
                                " configured (certificates cannot be"
                                " generated)"
                            )

                    listener_proxy: Proxy | None = None
                    proxy_config = listener_data.get("proxy")
                    if proxy_config is not None:
                        proxy_host = proxy_config.get("host")
                        proxy_port = proxy_config.get("port")
                        if proxy_host and proxy_port:
                            listener_proxy = Proxy(
                                proxy_host,
                                proxy_port,
                                proxy_config.get("user"),
                                proxy_config.get("pass"),
                            )
                        else:
                            util.print_warn(
                                "Skipping proxy block: no host/port"
                                " configured"
                            )

                    listener_response = listener_data.get("response")
                    if profile_response and not listener_response:
                        listener_response = profile_response
                    response = Response(listener_response)

                    listeners.add_http_listener(
                        HttpListener(
                            name=listener_name,
                            hosts=listener_hosts,
                            port=listener_port,
                            host_bind=listener_bind,
                            host_rotation=listener_rotation,
                            kill_date=listener_kill_date,
                            working_hours=listener_working_hours,
                            user_agent=listener_user_agent,
                            headers=listener_headers,
                            urls=listener_urls,
                            secure=listener_secure,
                            method=listener_method,
                            host_header=listener_host_header,
                            cert=listener_cert,
                            proxy=listener_proxy,
                            response=response,
                        )
                    )
                elif listener_type == "smb":
                    listener_pipename = listener_data.get("pipename")
                    profile_pipename = data.get("Pipename")
                    if not listener_pipename:
                        if profile_pipename and profile_pipename != "None":
                            listener_pipename = util.generate_pipename(
                                proc=profile_pipename
                            )
                        else:
                            listener_pipename = util.generate_pipename(
                                proc=random.choice(DEFAULT_PIPENAMES)
                            )
                    listeners.add_smb_listener(
                        SmbListener(
                            listener_name,
                            listener_pipename,
                            listener_data.get("killdate"),
                            listener_data.get("workinghours"),
                        )
                    )
                elif listener_type == "external":
                    listener_endpoint = listener_data.get("endpoint")
                    if not listener_endpoint:
                        listener_endpoint = util.generate_endpoint()
                    listeners.add_external_listener(
                        ExternalListener(listener_name, listener_endpoint)
                    )
        return listeners

    def _build_default_listeners(self, data: dict[str, Any]) -> Listeners:
        """Build the default random listeners."""
        if not self.quiet:
            util.print_good("Loading random listeners")
        host = self.host or ALL_INTERFACES
        if not self.hosts:
            hosts = self._random_hosts(host)
        else:
            hosts = _split_hosts(self.hosts)

        user_agent = data.get("User Agent") or DEFAULT_USER_AGENT
        headers = data.get("Headers") or DEFAULT_HEADERS
        urls = data.get("Request") or DEFAULT_URLS
        response = data.get("Response") or DEFAULT_RESPONSE

        listeners = Listeners()
        http_listener = HttpListener(
            name=DEFAULT_HTTP_LISTENER_NAME,
            hosts=hosts,
            port=str(self.port) if self.port else "80",
            host_bind=host,
            secure="false",
            user_agent=user_agent,
            headers=headers,
            urls=urls,
            response=response,
        )
        listeners.add_http_listener(http_listener)
        https_listener = HttpListener(
            name=DEFAULT_HTTPS_LISTENER_NAME,
            hosts=hosts,
            port="443",
            host_bind=host,
            secure="true",
            user_agent=user_agent,
            headers=headers,
            urls=urls,
            response=response,
        )
        listeners.add_http_listener(https_listener)
        listeners.add_smb_listener(DEFAULT_SMB_LISTENER)
        return listeners

    def _build_service(self) -> Service | None:
        """Build the optional service block."""
        service_block = self.config.get("service")
        if service_block is None:
            return None
        if not self.quiet:
            util.print_good("Creating optional service block")
        service_endpoint = service_block.get("endpoint")
        if not service_endpoint:
            service_endpoint = util.generate_endpoint()
        service_password = service_block.get("password")
        if not service_password:
            service_password = fake.password()
        return Service(endpoint=service_endpoint, password=service_password)

    def _build_webhook(self) -> WebHook | None:
        """Build the optional webhook block."""
        webhook_block = self.config.get("webhook")
        if webhook_block is None:
            return None
        discord = webhook_block.get("discord") or {}
        url = discord.get("url")
        if not url:
            util.print_warn(
                "Skipping webhook block: no discord url set (webhook"
                " urls cannot be generated)"
            )
            return None
        if not self.quiet:
            util.print_good("Creating optional webhook block")
        return WebHook(
            url=url,
            avatar_url=discord.get("avatar_url"),
            username=discord.get("user"),
        )

    def _build_demon_binary(
        self,
        demon_block: dict[str, Any],
        profile_magic_x64: Any,
        profile_magic_x86: Any,
    ) -> Binary | None:
        """Build the optional demon binary block."""
        binary_block = demon_block.get("binary")
        binary: Binary | None = None
        if binary_block is not None:
            header = binary_block.get("header") or {}
            magic_x64 = (
                header.get("magicmzx64")
                or header.get("magic_mz_x64")
                or util.generate_magic_mz()
            )
            magic_x86 = (
                header.get("magicmzx86")
                or header.get("magic_mz_x86")
                or util.generate_magic_mz()
            )
            compile_time = header.get("compile_time") or header.get(
                "compiletime"
            )
            image_size_x64 = header.get("image_size_x64") or header.get(
                "imagesizex64"
            )
            image_size_x86 = header.get("image_size_x86") or header.get(
                "imagesizex86"
            )
            binary = Binary(
                Header(
                    magic_mz_x64=magic_x64,
                    magic_mz_x86=magic_x86,
                    compile_time=compile_time,
                    image_size_x64=image_size_x64,
                    image_size_x86=image_size_x86,
                ),
                replace_strings_x64=(binary_block.get("replace_strings_x64")),
                replace_strings_x86=(binary_block.get("replace_strings_x86")),
            )
        if not binary and (profile_magic_x64 or profile_magic_x86):
            binary = Binary(
                Header(
                    magic_mz_x64=profile_magic_x64,
                    magic_mz_x86=profile_magic_x86,
                )
            )
        return binary

    def _build_demon_spawns(
        self,
        demon_block: dict[str, Any],
        profile_spawnx64: Any,
        profile_spawnx86: Any,
    ) -> tuple[str | None, str | None]:
        """Resolve the injection spawn paths from config and profile data."""
        injection = demon_block.get("injection") or {}
        if injection:
            unknown_keys = set(injection) - {
                "spawn32",
                "spawn64",
                "alloc",
                "execute",
            }
            if unknown_keys:
                util.print_warn(
                    "Ignoring unknown injection config keys:"
                    f" {sorted(unknown_keys)}"
                )
            if injection.get("alloc") or injection.get("execute"):
                util.print_warn(
                    "Injection Alloc/Execute are not part of the Havoc"
                    " profile schema; they will be omitted"
                )

        if not injection:
            spawn32 = None
            spawn64 = None
            if profile_spawnx86 and profile_spawnx86 != "None":
                spawn32 = profile_spawnx86
            if profile_spawnx64 and profile_spawnx64 != "None":
                spawn64 = profile_spawnx64
            return spawn64, spawn32

        raw_spawn32 = injection.get("spawn32")
        if raw_spawn32:
            spawn32 = _escape_spawn(raw_spawn32)
        elif profile_spawnx86 and profile_spawnx86 != "None":
            spawn32 = _escape_spawn(profile_spawnx86)
        else:
            spawn32 = None

        raw_spawn64 = injection.get("spawn64")
        if raw_spawn64:
            spawn64 = _escape_spawn(raw_spawn64)
        elif profile_spawnx64 and profile_spawnx64 != "None":
            spawn64 = _escape_spawn(profile_spawnx64)
        else:
            spawn64 = None

        return spawn64, spawn32

    def _build_demon(self, profile_data: dict[str, Any] | None) -> Demon:
        """Build the demon block."""
        if not self.quiet:
            util.print_good("Creating a demon :)")
        data = profile_data or {}
        demon_block = self.config.get("demon")

        if not demon_block:
            injection = Injection(arch=self.arch, sysnative=self.sysnative)
            sleep = random.choice(range(12, 60))
            jitter = random.choice(range(5, 70))
            sleep_technique = _profile_value(data.get("SleepTechnique"))
            return Demon(
                sleep=sleep,
                jitter=jitter,
                sleep_technique=sleep_technique,
                injection=injection,
            )

        demon_sleep = demon_block.get("sleep")
        if not demon_sleep:
            demon_sleep = data.get("Sleep") or random.choice(range(12, 60))
        demon_jitter = demon_block.get("jitter")
        if not demon_jitter:
            demon_jitter = data.get("Jitter") or random.choice(range(5, 70))
        demon_x_forwarded = demon_block.get("trustxforwardedfor") or data.get(
            "TrustXForwardedFor"
        )

        demon_binary = self._build_demon_binary(
            demon_block, data.get("MagicMzX64"), data.get("MagicMzX86")
        )

        # the legacy config implant block flattens into Demon fields
        implant_block = demon_block.get("implant")
        if implant_block and implant_block.get("sleep_mask"):
            util.print_warn(
                "demon.implant.sleep_mask is not part of the Havoc"
                " profile schema; ignoring"
            )
        demon_sleep_technique = demon_block.get("sleeptechnique")
        if not demon_sleep_technique and implant_block:
            demon_sleep_technique = implant_block.get("sleep_technique")
        if not demon_sleep_technique:
            demon_sleep_technique = _profile_value(data.get("SleepTechnique"))

        demon_indirect = demon_block.get("indirectsyscall")
        if demon_indirect is None:
            demon_indirect = _profile_value(data.get("IndirectSyscall"))
        demon_stack_dup = demon_block.get("stackduplication")
        if demon_stack_dup is None:
            demon_stack_dup = _profile_value(data.get("StackDuplication"))
        demon_proxy_loading = demon_block.get("proxyloading")
        demon_amsi_etw = demon_block.get("amsietwpatching") or _profile_value(
            data.get("AmsiEtwPatching")
        )
        demon_dotnet_pipe = demon_block.get(
            "dotnetnamepipe"
        ) or _profile_value(data.get("DotNetNamePipe"))

        spawn64, spawn32 = self._build_demon_spawns(
            demon_block,
            data.get("Spawnx64"),
            data.get("Spawnx86"),
        )
        demon_injection = Injection(
            spawn_x64=spawn64,
            spawn_x86=spawn32,
            arch=self.arch,
            sysnative=self.sysnative,
        )

        return Demon(
            sleep=demon_sleep,
            jitter=demon_jitter,
            trust_x_forwarded_for=demon_x_forwarded,
            sleep_technique=demon_sleep_technique,
            indirect_syscall=demon_indirect,
            stack_duplication=demon_stack_dup,
            proxy_loading=demon_proxy_loading,
            amsi_etw_patching=demon_amsi_etw,
            dotnet_name_pipe=demon_dotnet_pipe,
            binary=demon_binary,
            injection=demon_injection,
        )
