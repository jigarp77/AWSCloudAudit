from cloudaudit.scanners.security import SecurityScanner
from cloudaudit.scanners.cost import CostScanner
from cloudaudit.scanners.additional import (
    AccessScanner,
    HealthScanner,
    NetworkScanner,
    DataProtectionScanner,
)

MODULE_SCANNER_MAP = {
    "security":        SecurityScanner,
    "cost":            CostScanner,
    "access":          AccessScanner,
    "health":          HealthScanner,
    "network":         NetworkScanner,
    "data_protection": DataProtectionScanner,
}

__all__ = [
    "SecurityScanner", "CostScanner", "AccessScanner",
    "HealthScanner", "NetworkScanner", "DataProtectionScanner",
    "MODULE_SCANNER_MAP",
]
