"""Order keys for the four version grammars."""

import re
from functools import lru_cache

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
NUMBER = r"(?:0|[1-9][0-9]{0,8})"
CORE = rf"({NUMBER})\.({NUMBER})\.({NUMBER})"
IDENTIFIERS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
PLAIN = re.compile(CORE)
WREN = re.compile(rf"{CORE}(?:-({IDENTIFIERS}))?(?:\+{IDENTIFIERS})?")
HERON = re.compile(rf"(?:({NUMBER})!)?({NUMBER}(?:\.{NUMBER}){{0,4}})"
                   rf"(?:(a|b|rc)({NUMBER})|\.(post|dev)({NUMBER}))?")
CRANE = re.compile(rf"(?:({NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
RUN = re.compile(r"([^0-9]*)([0-9]*)")
SUFFIX = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
CRANE_MARK = {"~": -1, ".": 128, "+": 129}
LOWEST = ()
HIGHEST = (float("inf"),)


def crane_part(value):
    runs = []
    for letters, digits in RUN.findall(value):
        if len(digits) > 9:
            raise ValueError("Digit run is too long")
        if letters or digits:
            letters_key = tuple(CRANE_MARK.get(char, ord(char)) for char in letters)
            runs.append(((*letters_key, 0), int(digits or 0)))
    # An explicit end compares above a further tilde and below any letter.
    return (*runs, ((0,), 0))


@lru_cache(maxsize=32768)
def order(ecosystem, value):
    if len(value) > 64:
        raise ValueError("Version is too long")
    pattern = {"plain": PLAIN, "wren": WREN, "heron": HERON, "crane": CRANE}[ecosystem]
    match = pattern.fullmatch(value)
    if match is None:
        raise ValueError("Invalid version")
    if ecosystem == "plain":
        return tuple(map(int, match.groups()))
    if ecosystem == "wren":
        major, minor, patch, prerelease = match.groups()
        identifiers = []
        for part in prerelease.split(".") if prerelease is not None else ():
            if part.isdigit():
                if re.fullmatch(NUMBER, part) is None:
                    raise ValueError("Invalid numeric identifier")
                identifiers.append((1, int(part)))
            else:
                identifiers.append((0, part))
        return int(major), int(minor), int(patch), prerelease is None, tuple(identifiers)
    if ecosystem == "heron":
        epoch, release, pre, pre_number, post, post_number = match.groups()
        parts = tuple(map(int, release.split(".")))
        parts += (0,) * (5 - len(parts))
        return int(epoch or 0), parts, SUFFIX[pre or post], int(pre_number or post_number or 0)
    epoch, upstream, revision = match.groups()
    return int(epoch or 0), crane_part(upstream), crane_part(revision or "0")
