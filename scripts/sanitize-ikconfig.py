#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""
Filter hidden COS17 / KernelSU / SuSFS / NoMount / fgetpriority / Baseband Guard
menus, comments, and options from kernel/config_data before it is compressed into
kernel/config_data.gz (/proc/config.gz and IKCFG_ST..IKCFG_ED in the kernel Image).

The real .config used by Kbuild, cfgcheck.py, and debug artifacts is untouched.
"""

import re
import sys

HIDDEN_CFG_RE = re.compile(
    r"^(?:# )?CONFIG_(?:KSU|BBG|NOMOUNT|FGETPRIORITY)(?:[_= ]|$)"
)
HIDDEN_MENU_TITLE_RE = re.compile(
    r"^(?:KernelSU|SUSFS|SuSFS|Baseband Guard|NoMount|fgetpriority)\b",
    re.IGNORECASE,
)
HIDDEN_COMMENT_RE = re.compile(
    r"^# .*(?:KernelSU|BakaSU|SUSFS|susfs4ksu|simonpunk|Baseband Guard|NoMount|fgetpriority)",
    re.IGNORECASE,
)
LSM_LINE_RE = re.compile(r'^(CONFIG_LSM=")([^"]*)(")$')


def sanitize_config_lines(lines: list) -> list:
    out = []
    skip_until = None
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        stripped = line.rstrip("\r\n")

        if skip_until is not None:
            if stripped == skip_until:
                skip_until = None
            i += 1
            continue

        # Detect Kconfig 3-line menu/comment header block:
        #   #
        #   # <Menu Title>
        #   #
        # and skip through "# end of <Menu Title>" only when a matching end marker exists
        # (Kconfig comments emit the 3-line header without an end marker).
        if (
            stripped == "#"
            and i + 2 < n
            and lines[i + 1].startswith("# ")
            and lines[i + 2].rstrip("\r\n") == "#"
        ):
            title = lines[i + 1].rstrip("\r\n")[2:]
            if HIDDEN_MENU_TITLE_RE.match(title):
                if out and out[-1].strip() == "":
                    out.pop()
                end_marker = f"# end of {title}"
                if any(l.rstrip("\r\n") == end_marker for l in lines[i + 3 :]):
                    skip_until = end_marker
                i += 3
                continue

        if HIDDEN_CFG_RE.match(stripped) or HIDDEN_COMMENT_RE.match(stripped):
            i += 1
            continue

        m = LSM_LINE_RE.match(stripped)
        if m:
            lsms = [x for x in m.group(2).split(",") if x and x != "baseband_guard"]
            out.append(f'{m.group(1)}{",".join(lsms)}{m.group(3)}\n')
            i += 1
            continue

        out.append(line)
        i += 1

    # Collapse consecutive blank lines left behind by removed blocks
    cleaned = []
    blank_run = 0
    for line in out:
        if line.strip() == "":
            blank_run += 1
            if blank_run <= 1:
                cleaned.append(line)
        else:
            blank_run = 0
            cleaned.append(line)
    return cleaned


def main(argv: list) -> int:
    if len(argv) != 2:
        print("Usage: sanitize-ikconfig.py <config-file>", file=sys.stderr)
        return 2
    with open(argv[1], "r", encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
    sys.stdout.writelines(sanitize_config_lines(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
