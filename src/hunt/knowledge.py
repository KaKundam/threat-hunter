"""Tri thức tĩnh về Windows dùng chung cho: các "sự thật" trong trace, kiểm tra IoC có đặc trưng
hay không, và kiểm tra luật Sigma. Chỉ dùng thư viện chuẩn để import ở đâu cũng được.

Danh sách ở đây là điểm khởi đầu, hãy bổ sung theo dữ liệu thực tế của bạn.
"""
import ntpath
import re
from typing import Optional

# Tiến trình hệ thống thường gặp: tên này mà chạy ngoài thư mục hệ thống là đáng ngờ.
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

# Chỉ các vị trí "mạnh": phần mềm hợp lệ hiếm khi chạy từ đây. Cố ý KHÔNG đưa AppData chung
# vào vì OneDrive, Teams, trình duyệt... đều cài ở đó và sẽ làm lệch kết luận.
_RISKY_LOCATIONS = (
    ("Temp", "\\temp\\"),
    ("Downloads", "\\downloads\\"),
    ("Public", "\\users\\public\\"),
    ("Recycle Bin", "\\$recycle.bin\\"),
)

RISKY_LOCATION_FRAGMENTS = tuple(fragment for _, fragment in _RISKY_LOCATIONS)

# Công cụ dòng lệnh hợp lệ hay bị lạm dụng để ghi khóa duy trì quyền truy cập.
LOLBIN_WRITERS = frozenset({
    "reg.exe", "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "schtasks.exe", "wmic.exe", "bitsadmin.exe",
})

# Đoạn đường dẫn Registry thường dùng để duy trì quyền truy cập (chữ thường, dấu \).
PERSISTENCE_KEY_FRAGMENTS = (
    "\\currentversion\\run\\",
    "\\currentversion\\runonce\\",
    "\\winlogon\\shell",
    "\\winlogon\\userinit",
    "\\image file execution options\\",
)

# Tập tin do chính công cụ tự tạo, không phải dấu hiệu của kẻ tấn công.
KNOWN_BENIGN_FILE_PATTERNS = (
    re.compile(r"__psscriptpolicytest_[a-z0-9._]+\.ps1$", re.IGNORECASE),
)


def normalize_path(path: Optional[str]) -> str:
    """Chữ thường, dùng dấu \\ và bỏ ký tự ổ đĩa."""
    text = (path or "").replace("/", "\\").lower().strip()
    return re.sub(r"^[a-z]:", "", text)


def _basename(path: Optional[str]) -> str:
    return ntpath.basename(normalize_path(path))


def is_standard_system_path(path: Optional[str]) -> bool:
    p = normalize_path(path)
    return p in _SYSTEM_EXACT or p.startswith(_SYSTEM_DIRS)


def is_legit_system_binary(path: Optional[str]) -> bool:
    """Tên là tiến trình hệ thống VÀ nằm đúng thư mục hệ thống."""
    return _basename(path) in SYSTEM_BINARIES and is_standard_system_path(path)


def system_name_outside_system_dir(path: Optional[str]) -> bool:
    """Mang tên tiến trình hệ thống nhưng chạy ngoài thư mục hệ thống (dấu hiệu giả mạo)."""
    return _basename(path) in SYSTEM_BINARIES and not is_standard_system_path(path)


def user_writable_location(path: Optional[str]) -> Optional[str]:
    """Nhãn của vị trí rủi ro mà đường dẫn nằm trong (Temp, Downloads...), hoặc None."""
    p = normalize_path(path)
    for label, fragment in _RISKY_LOCATIONS:
        if fragment in p:
            return label
    return None


def is_known_benign_artifact(path: Optional[str]) -> bool:
    text = (path or "").replace("/", "\\")
    return any(pattern.search(text) for pattern in KNOWN_BENIGN_FILE_PATTERNS)


def binary_name(value: Optional[str]) -> str:
    """Tên file chữ thường của một đường dẫn hoặc mẫu Sigma như '*\\powershell.exe'."""
    return ntpath.basename((value or "").replace("/", "\\").strip("*").lower())