"""Network-interface discovery and validation for packet capture."""

from __future__ import annotations

from scapy.all import get_if_list


class InterfaceError(ValueError):
    """Raised when a requested network interface is unavailable."""


class InterfaceManager:
    """Thin wrapper around Scapy's platform-specific interface inventory."""

    def available_interfaces(self) -> tuple[str, ...]:
        """Return interface names Scapy can see on this host."""

        return tuple(str(name) for name in get_if_list())

    def validate(self, interface: str) -> str:
        """Return a valid interface name or raise with the visible choices."""

        requested = interface.strip()
        if not requested:
            raise InterfaceError("A network interface name is required")

        available = self.available_interfaces()
        if requested not in available:
            choices = ", ".join(available) if available else "(none detected)"
            raise InterfaceError(
                f"Interface {requested!r} was not found. Available: {choices}"
            )
        return requested

