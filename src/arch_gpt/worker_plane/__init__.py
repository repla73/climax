"""Optional specialized execution-plane worker boundary (Climax M13)."""
from .protocol import PROTOCOL, WorkerDescriptor, WorkerProtocolError
from .service import StdioWorkerServer, WorkerService

__all__ = [
    "PROTOCOL", "StdioWorkerServer", "WorkerDescriptor",
    "WorkerProtocolError", "WorkerService",
]
