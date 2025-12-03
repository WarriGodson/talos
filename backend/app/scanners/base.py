"""
Base scanner abstract class.

All scanner modules must inherit from this base class and implement the run method.
"""

from abc import ABC, abstractmethod
from typing import Dict, Any


class BaseScanner(ABC):
    """
    Abstract base class for all scanner modules.

    Attributes:
        name: Scanner module name
        description: Brief description of what the scanner does
    """

    name: str = "base"
    description: str = "Base scanner class"

    @abstractmethod
    async def run(self, target: str) -> Dict[str, Any]:
        """
        Execute the scanner against the target.

        Args:
            target: The target domain, hostname, or IP address

        Returns:
            Dictionary containing scan results with at least:
            - module: str (scanner name)
            - description: str (what was scanned)
            - Additional scanner-specific fields

        Raises:
            Exception: Scanner-specific exceptions should be caught and
                      returned in the results dictionary under 'error' key
        """

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__}: {self.name}>"
