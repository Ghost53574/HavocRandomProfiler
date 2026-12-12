"""Shared constants for the Havoc profile generator."""

import os
from enum import Enum


class Arch(Enum):
    """Supported agent architectures."""

    X86 = 0
    X64 = 1
    X86_64 = 3


# Default profile settings
ALL_INTERFACES = "0.0.0.0"
LOCALHOST = "127.0.0.1"
DEFAULT_PORT = 40056
DEFAULT_MIN_PORT = 1024
DEFAULT_MAX_PORT = 65534
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/96.0.4664.110 Safari/537.36"
)
DEFAULT_RESPONSE = [
    "Content-type: text/plain; charset=utf-8",
    "Connection: keep-alive",
    "Cache-control: non-cache",
]
DEFAULT_HEADERS = [
    "Content-type: text/plain; charset=utf-8",
    "Accept-Language: en-US",
]
DEFAULT_URLS = [
    "/images/dog.jpg",
    "/images/cat.jpg",
    "/images/dolphin.jpg",
]

# Default files needed
DEFAULT_COMPILER_X64 = "x86_64-w64-mingw32-gcc"
DEFAULT_COMPILER_X86 = "i686-w64-mingw32-gcc"
DEFAULT_ASSEMBLER = "nasm"

# Windows directories, escaped for the yaotl profile string: two backslashes
# in the generated file are read as one backslash by the yaotl parser.
WINDOWS_DIR_ROOT = "C:\\\\Windows"
WINDOWS_DIR_SYSTEM32 = "\\\\System32"
WINDOWS_DIR_SYSWOW64 = "\\\\SysWow64"
WINDOWS_SEP = "\\\\"

# Default OPSEC safer programs to spawn to
DEFAULT_SPAWNTO_OPSEC = {
    "gpupdate": "gpupdate.exe /Target:User /Sync /Force",
    "werfault": "Werfault.exe",
    "svchost": "svchost.exe -k netsvcs",
    "dashost": "dasHost.exe ",
    "dllhost": "dllhost.exe /PROCESSID:",
    "conhost": "conhost.exe 0x4",
    "taskhostw": "taskhostw.exe",
}

DEFAULT_SPAWNTO_ONLY_SYSNATIVE = [
    "dashost",
    "taskhostw",
    "conhost",
]

DEFAULT_SPAWNTO_ALL = [
    "gpupdate",
    "werfault",
    "svchost",
    "dashost",
    "dllhost",
    "conhost",
    "taskhostw",
]

DEFAULT_PIPENAMES = [
    "winsock",
    "mojo",
    "crashpad",
    "chromesync",
    "gecko",
    "guid",
    "chrome",
    "discord",
    "shellex",
    "pshost",
    "tcppipe",
    "ntsvcs",
    "trkwks",
]

DEFAULT_HTTP_LISTENER_NAME = "Agent Listener - HTTP"
DEFAULT_HTTPS_LISTENER_NAME = "Agent Listener - HTTP/s"
DEFAULT_SMB_LISTENER_NAME = "Pivot - Smb"

MAX_WEEKS = 52

SEARCH_PATH = os.environ["PATH"]
