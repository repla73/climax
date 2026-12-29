"""Legacy CLI entry point. The private implementation cannot be run as a module."""
import sys

from arch_gpt import _lifecycle_impl

if __name__ == "__main__":
    _lifecycle_impl.main()
else:
    # Preserve the shared module identity of existing Python callers.
    sys.modules[__name__] = _lifecycle_impl
