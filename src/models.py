"""Shared constants and the CheckResult data structure."""
from dataclasses import asdict, dataclass

# Check outcomes
PASS = "PASS"
FAIL = "FAIL"
ERROR = "ERROR"  # the scanner could not read the setting (e.g. access denied)

# Severities (INFO is only used for passing checks)
INFO = "INFO"
LOW = "LOW"
MEDIUM = "MEDIUM"
HIGH = "HIGH"
SEVERITY_RANK = {INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3}


@dataclass
class CheckResult:
    """The outcome of one security check on one bucket."""

    bucket: str
    check: str          # public_access_block | encryption | versioning | bucket_access
    status: str         # PASS | FAIL | ERROR
    severity: str       # INFO for PASS, otherwise LOW | MEDIUM | HIGH
    message: str
    remediation: str = ""

    def to_dict(self) -> dict:
        return asdict(self)
