from .detector import detect_typosquatting, run_typosquatting_check
from .maven import detect_maven_typosquatting

__version__ = "0.1.0"
__all__ = [
    "detect_typosquatting",
    "run_typosquatting_check",
    "detect_maven_typosquatting",
    "__version__",
]
