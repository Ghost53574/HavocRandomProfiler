"""Write a generated profile dict into the Havoc yaotl profile format."""

import json
from typing import Any


def _escape(value: object) -> str:
    """Escape a scalar for embedding inside a double-quoted string."""
    return str(value).replace("\\", "\\\\").replace('"', '\\"')


def _as_int(value: Any, default: int = 0) -> int:
    """Coerce a value to int for yaotl numeric attributes."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _string_list(values: list[str] | None) -> str:
    """Render a list as a yaotl list of strings."""
    return json.dumps(list(values) if values else [])


def _string_map(values: dict[str, str] | None) -> str:
    """Render a dict as a yaotl map of strings."""
    if not values:
        return "{}"
    items = ", ".join(
        f'"{_escape(key)}" = "{_escape(value)}"'
        for key, value in values.items()
    )
    return "{" + items + "}"


class Writer:
    """Render the profile dict as yaotl and write it to disk or stdout."""

    def __init__(self, filename: str | None = None) -> None:
        self.filename = filename

    def write(self, profile: dict[str, Any]) -> None:
        """Render and save (or print) the profile."""
        output = self._teamserver_block(profile["Teamserver"])
        output += self._operators_block(profile["Operators"])
        output += self._listeners_block(profile["Listeners"])
        output += self._service_block(profile.get("Service"))
        output += self._webhook_block(profile.get("WebHook"))
        output += self._demon_block(profile["Demon"])

        if self.filename:
            with open(self.filename, "w") as profile_file:
                profile_file.write(output)
        else:
            print(output)

    def _teamserver_block(self, teamserver: dict[str, Any]) -> str:
        """Render the Teamserver block."""
        host = _escape(teamserver["Host"])
        port = _as_int(teamserver["Port"], 40056)
        build = teamserver["Build"]
        compiler64 = build["Compiler64"]
        compiler86 = build["Compiler86"]
        nasm = build["Nasm"]
        return f"""Teamserver {{
    Host = "{host}"
    Port = {port}

    Build {{
        Compiler64 = "{compiler64}"
        Compiler86 = "{compiler86}"
        Nasm = "{nasm}"
    }}
}}
"""

    def _operators_block(self, operators: dict[str, Any]) -> str:
        """Render the Operators block."""
        operator_block = "Operators {"
        for operator_user, entry in operators.items():
            operator_pass = entry["Password"]
            user = _escape(operator_user)
            password = _escape(operator_pass)
            operator_block += f"""
    user "{user}" {{
        Password = "{password}"
    }}
"""
        return operator_block + "}\n"

    def _listeners_block(self, listeners: list[dict[str, Any]]) -> str:
        """Render the Listeners block."""
        listener_block = "Listeners {"
        for listener in listeners:
            for listener_type, data in listener.items():
                if listener_type == "Http":
                    listener_block += self._http_listener_block(data)
                elif listener_type == "Smb":
                    listener_block += self._smb_listener_block(data)
                elif listener_type == "External":
                    listener_block += self._external_listener_block(data)
        return listener_block + "}\n"

    def _http_listener_block(self, listener: dict[str, Any]) -> str:
        """Render a single Http listener block."""
        name = _escape(listener.get("Name"))
        kill_date = listener.get("KillDate")
        working_hours = listener.get("WorkingHours")
        listener_hosts = listener.get("Hosts")
        listener_bind = listener.get("HostBind")
        listener_rotation = listener.get("HostRotation")
        listener_port = listener.get("PortBind")
        listener_secure = str(listener.get("Secure")).lower()
        listener_user_agent = _escape(listener.get("UserAgent"))
        listener_urls = listener.get("Urls")
        listener_headers = listener.get("Headers")
        listener_method = listener.get("Method")
        listener_host_header = listener.get("HostHeader")
        listener_cert = listener.get("Cert")
        listener_proxy = listener.get("Proxy")
        listener_response = (listener.get("Response") or {}).get(
            "Headers"
        ) or []

        block = f"""
    Http {{
        Name         = "{name}"
        KillDate     = "{kill_date}"
        WorkingHours = "{working_hours}"
        Hosts        = {_string_list(listener_hosts)}
        HostBind     = "{listener_bind}"
        HostRotation = "{listener_rotation}"
        PortBind     = {listener_port}
        PortConn     = {listener_port}
        Secure       = {listener_secure}
        UserAgent    = "{listener_user_agent}"
        Uris         = {_string_list(listener_urls)}
        Headers      = {_string_list(listener_headers)}
"""
        if listener_method:
            method = _escape(listener_method)
            block += f'        Method       = "{method}"\n'
        if listener_host_header:
            host_header = _escape(listener_host_header)
            block += f'        HostHeader   = "{host_header}"\n'
        if listener_cert:
            cert = _escape(listener_cert["Cert"])
            key = _escape(listener_cert["Key"])
            block += f"""
        Cert {{
            Cert = "{cert}"
            Key  = "{key}"
        }}
"""
        if listener_proxy:
            proxy_type = _escape(listener_proxy.get("Type", "http"))
            proxy_host = _escape(listener_proxy["Host"])
            proxy_port = listener_proxy["Port"]
            block += f"""
        Proxy {{
            Type = "{proxy_type}"
            Host = "{proxy_host}"
            Port = {proxy_port}
"""
            if listener_proxy.get("Username") and listener_proxy.get(
                "Password"
            ):
                proxy_user = _escape(listener_proxy["Username"])
                proxy_pass = _escape(listener_proxy["Password"])
                block += (
                    f'            Username = "{proxy_user}"\n'
                    f'            Password = "{proxy_pass}"\n'
                )
            block += "        }\n"
        block += f"""
        Response {{
            Headers = {_string_list(listener_response)}
        }}
    }}
"""
        return block

    def _smb_listener_block(self, listener: dict[str, Any]) -> str:
        """Render a single Smb listener block."""
        name = _escape(listener.get("Name"))
        pipename = _escape(listener.get("Pipename"))
        kill_date = listener.get("KillDate")
        working_hours = listener.get("WorkingHours")
        block = f"""
    Smb {{
        Name         = "{name}"
        PipeName     = "{pipename}"
"""
        if kill_date:
            block += f'        KillDate     = "{kill_date}"\n'
        if working_hours:
            block += f'        WorkingHours = "{working_hours}"\n'
        return block + "    }\n"

    def _external_listener_block(self, listener: dict[str, Any]) -> str:
        """Render a single External listener block."""
        name = _escape(listener.get("Name"))
        endpoint = _escape(listener.get("Endpoint"))
        return f"""
    External {{
        Name      = "{name}"
        Endpoint  = "{endpoint}"
    }}
"""

    def _service_block(self, service: dict[str, Any] | None) -> str:
        """Render the optional Service block."""
        if not service:
            return ""
        endpoint = _escape(service["Endpoint"])
        password = _escape(service["Password"])
        return f"""Service {{
    Endpoint = "{endpoint}"
    Password = "{password}"
}}
"""

    def _webhook_block(self, webhook: dict[str, Any] | None) -> str:
        """Render the optional WebHook block."""
        if not webhook:
            return ""
        discord = webhook.get("Discord", {})
        url = _escape(discord.get("Url"))
        block = f"""WebHook {{
    Discord {{
        Url = "{url}"
"""
        if discord.get("AvatarUrl"):
            avatar_url = _escape(discord["AvatarUrl"])
            block += f'        AvatarUrl = "{avatar_url}"\n'
        if discord.get("User"):
            user = _escape(discord["User"])
            block += f'        User = "{user}"\n'
        return block + "    }\n}\n"

    def _demon_block(self, demon: dict[str, Any]) -> str:
        """Render the Demon block."""
        demon_sleep = _as_int(demon["Sleep"], 10)
        demon_jitter = _as_int(demon["Jitter"], 15)
        demon_x_forwarded = demon.get("TrustXForwardedFor")
        demon_sleep_technique = demon.get("SleepTechnique")
        demon_indirect = demon.get("IndirectSyscall")
        demon_stack_dup = demon.get("StackDuplication")
        demon_proxy_loading = demon.get("ProxyLoading")
        demon_amsi_etw = demon.get("AmsiEtwPatching")
        demon_dotnet_pipe = demon.get("DotNetNamePipe")
        demon_binary = demon.get("Binary")
        injection = demon["Injection"]
        injection_spawn64 = injection["Spawn64"]
        injection_spawn32 = injection["Spawn32"]

        # Alloc/Execute are intentionally not emitted: they are not part of
        # the Havoc profile schema (teamserver/pkg/profile/config.go).
        demon_block = f"""Demon {{
    Sleep  = {demon_sleep}
    Jitter = {demon_jitter}"""
        if demon_x_forwarded:
            demon_block += f"""
    TrustXForwardedFor = {demon_x_forwarded}
"""
        if demon_sleep_technique:
            sleep_technique = _escape(demon_sleep_technique)
            demon_block += f"""
    SleepTechnique = "{sleep_technique}"
"""
        if demon_indirect is not None:
            demon_block += f"""
    IndirectSyscall = {demon_indirect}
"""
        if demon_stack_dup is not None:
            demon_block += f"""
    StackDuplication = {demon_stack_dup}
"""
        if demon_proxy_loading:
            proxy_loading = _escape(demon_proxy_loading)
            demon_block += f"""
    ProxyLoading = "{proxy_loading}"
"""
        if demon_amsi_etw:
            amsi_etw = _escape(demon_amsi_etw)
            demon_block += f"""
    AmsiEtwPatching = "{amsi_etw}"
"""
        if demon_dotnet_pipe:
            dotnet_pipe = _escape(demon_dotnet_pipe)
            demon_block += f"""
    DotNetNamePipe = "{dotnet_pipe}"
"""
        if demon_binary:
            header = demon_binary.get("Header") or {}
            magic_x64 = header.get("MagicMz-x64")
            magic_x86 = header.get("MagicMz-x86")
            compile_time = header.get("CompileTime")
            image_x64 = header.get("ImageSize-x64")
            image_x86 = header.get("ImageSize-x86")
            replace_x64 = demon_binary.get("ReplaceStrings-x64")
            replace_x86 = demon_binary.get("ReplaceStrings-x86")
            demon_block += "\n    Binary {\n        Header {\n"
            if magic_x64:
                demon_block += f'            MagicMz-x64 = "{magic_x64}"\n'
            if magic_x86:
                demon_block += f'            MagicMz-x86 = "{magic_x86}"\n'
            if compile_time:
                compile_time = _escape(compile_time)
                demon_block += f'            CompileTime = "{compile_time}"\n'
            if image_x64:
                demon_block += (
                    f"            ImageSize-x64 = " f"{_as_int(image_x64)}\n"
                )
            if image_x86:
                demon_block += (
                    f"            ImageSize-x86 = " f"{_as_int(image_x86)}\n"
                )
            demon_block += "        }\n"
            if replace_x64:
                demon_block += (
                    f"        ReplaceStrings-x64 = "
                    f"{_string_map(replace_x64)}\n"
                )
            if replace_x86:
                demon_block += (
                    f"        ReplaceStrings-x86 = "
                    f"{_string_map(replace_x86)}\n"
                )
            demon_block += "    }"
        demon_block += f"""
    Injection {{
        Spawn64 = "{injection_spawn64}"
        Spawn32 = "{injection_spawn32}"
    }}
}}"""
        return demon_block
