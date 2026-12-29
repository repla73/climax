"""Platform-neutral execution adapter registry."""

from .registry import AdapterRegistration, AdapterRegistry, RegistryError

__all__ = ["AdapterRegistration", "AdapterRegistry", "RegistryError"]
