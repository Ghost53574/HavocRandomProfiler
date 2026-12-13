"""Command line argument parsing for the Havoc profile generator."""

import argparse

from .util import str_to_bool


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="Havoc profile generator",
        description="Generate Havoc C2 profiles with ease and randomness",
    )
    parser.add_argument(
        "-c",
        "--config",
        type=str,
        required=False,
        default=None,
        help="Path to the JSON config file; omit for a random profile",
    )
    parser.add_argument(
        "-r",
        "--read",
        type=str,
        action="store",
        default="Nothing",
        help="Directory to read CS profiles from",
    )
    parser.add_argument(
        "-l",
        "--list",
        type=str_to_bool,
        nargs="?",
        const=True,
        default=False,
        help="List supported profiles",
    )
    parser.add_argument(
        "-s",
        "--sysnative",
        type=str_to_bool,
        nargs="?",
        const=True,
        default=False,
        help="Only support sysnative for spawn to",
    )
    parser.add_argument(
        "-a",
        "--arch",
        type=str,
        action="store",
        default="Nothing",
        help="Selected architecture between x86, x64 & x86_64",
    )
    parser.add_argument(
        "-p",
        "--profile",
        type=str,
        action="store",
        default="Nothing",
        help="Select a traffic profile",
    )
    parser.add_argument(
        "-H",
        "--host",
        type=str,
        action="store",
        default="Nothing",
        help="The listeners ip",
    )
    parser.add_argument(
        "-S",
        "--hosts",
        type=str,
        action="store",
        default="Nothing",
        help="The hosts array in the form of 10.0.0.1,10.0.0.2",
    )
    parser.add_argument(
        "-P",
        "--port",
        type=str,
        action="store",
        default="Nothing",
        help="Set the port for listeners to listen on",
    )
    parser.add_argument(
        "-L",
        "--listeners",
        type=str,
        action="store",
        default="Nothing",
        help="Set the listeners to use",
    )
    parser.add_argument(
        "-E",
        "--evasion",
        type=str_to_bool,
        nargs="?",
        const=True,
        default=False,
        help="Set beacon defaults to be more evasive",
    )
    parser.add_argument(
        "-M",
        "--mports",
        type=str,
        action="store",
        default="Nothing",
        help="Set's the min port and max port for randomization",
    )
    parser.add_argument(
        "-o",
        "--outfile",
        type=str,
        action="store",
        default="Nothing",
        help="Output file of the final Havoc C2 profile",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        type=str_to_bool,
        nargs="?",
        const=True,
        default=False,
        help="Do not show banner",
    )
    return parser
