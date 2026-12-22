"""Static Windows knowledge shared by: the FACTS section of a trace, IoC specificity checks,
and Sigma rule linting. Standard library only, so it can be imported anywhere.

Extend these lists as new evidence appears.
"""
import ntpath
import re
from typing import Optional

# Common system binaries: one of these names running outside a system directory is suspicious.
SYSTEM_BINARIES = frozenset({
    "cmd.exe", "powershell.exe", "reg.exe", "svchost.exe", "lsass.exe", "services.exe",
    "csrss.exe", "smss.exe", "wininit.exe", "winlogon.exe", "explorer.exe", "taskhostw.exe",
    "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe", "certutil.exe",
    "schtasks.exe", "net.exe", "net1.exe", "whoami.exe", "tasklist.exe", "taskkill.exe",
    "wmic.exe", "bitsadmin.exe", "conhost.exe", "dllhost.exe", "spoolsv.exe", "userinit.exe",
    "msiexec.exe", "sc.exe",
})

_SYSTEM_DIRS = ("\\windows\\system32\\", "\\windows\\syswow64\\", "\\windows\\winsxs\\")
_SYSTEM_EXACT = frozenset({"\\windows\\explorer.exe"})

# Strong locations only: legitimate software rarely runs from here. Generic AppData is deliberately
# NOT included because OneDrive, Teams, browsers... install there and would skew the verdict.
_RISKY_LOCATIONS = (
    ("Temp", "\\temp\\"),
    ("Downloads", "\\downloads\\"),
    ("Public", "\\users\\public\\"),
    ("Recycle Bin", "\\$recycle.bin\\"),
)

RISKY_LOCATION_FRAGMENTS = tuple(fragment for _, fragment in _RISKY_LOCATIONS)

# Legitimate command-line tools commonly abused to write persistence keys (LOLBins).
LOLBIN_WRITERS = frozenset({
    "reg.exe", "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "schtasks.exe", "wmic.exe", "bitsadmin.exe",
})

# Registry path fragments commonly used for persistence (lower case, backslashes).
PERSISTENCE_KEY_FRAGMENTS = (
    "\\currentversion\\run\\",
    "\\currentversion\\runonce\\",
    "\\winlogon\\shell",
    "\\winlogon\\userinit",
    "\\image file execution options\\",
)

# Files created by the tooling itself, not attacker artifacts.
KNOWN_BENIGN_FILE_PATTERNS = (
    re.compile(r"__psscriptpolicytest_[a-z0-9._]+\.ps1$", re.IGNORECASE),
)


def normalize_path(path: Optional[str]) -> str:
    """Lower case, backslashes, drive letter removed."""
    text = (path or "").replace("/", "\\").lower().strip()
    return re.sub(r"^[a-z]:", "", text)


def _basename(path: Optional[str]) -> str:
    return ntpath.basename(normalize_path(path))


def is_standard_system_path(path: Optional[str]) -> bool:
    p = normalize_path(path)
    return p in _SYSTEM_EXACT or p.startswith(_SYSTEM_DIRS)


def is_legit_system_binary(path: Optional[str]) -> bool:
    """System binary name AND located in a standard system directory."""
    return _basename(path) in SYSTEM_BINARIES and is_standard_system_path(path)


def system_name_outside_system_dir(path: Optional[str]) -> bool:
    """System binary name running outside a system directory (masquerading indicator)."""
    return _basename(path) in SYSTEM_BINARIES and not is_standard_system_path(path)


def user_writable_location(path: Optional[str]) -> Optional[str]:
    """Label of the risky location containing the path (Temp, Downloads...), or None."""
    p = normalize_path(path)
    for label, fragment in _RISKY_LOCATIONS:
        if fragment in p:
            return label
    return None


def is_known_benign_artifact(path: Optional[str]) -> bool:
    text = (path or "").replace("/", "\\")
    return any(pattern.search(text) for pattern in KNOWN_BENIGN_FILE_PATTERNS)


def binary_name(value: Optional[str]) -> str:
    """Lower-case file name of a path or of a Sigma pattern such as '*\\powershell.exe'."""
    return ntpath.basename((value or "").replace("/", "\\").strip("*").lower())
