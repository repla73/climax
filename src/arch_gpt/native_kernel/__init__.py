"""PI-N3 deterministic NativeExecutionKernel implementation.

Internal only. The stable control plane exposes closed typed capabilities; the
sandbox boundary is the fixed S->R broker, never a generic runtime API.
"""

from ._linux_sealing import install_fcntl_sealing_abi

# CPython may omit Linux seal symbols based on build headers. Install CLImax's
# stable Linux UAPI bindings before importing submodules that use fcntl seals.
install_fcntl_sealing_abi()

from .artifacts import ArtifactRegistry
from .capability import CapabilityDefinition, CapabilityRegistry
from .context import OperationContext, OperationContextBroker
from .containment import LinuxContainmentProbe
from .crun_backend import ApprovedExecutionTarget, CrunCommandFactory, DirectCrunBackend, DirectCrunPolicy, ResourcePolicy
from .errors import ErrorCode, KernelError
from .kernel import DriverResult, NativeExecutionKernel
from .model import EffectClass, ExecutableIdentity, OperationState, ProcessPlan, ReadinessReport, ReplayClass, RuntimeArtifactMount, StdinDescriptor
from .sandbox_broker import BrokerReadiness, SandboxCollection, SandboxStatus, UnixSandboxBrokerClient, UnixSandboxBrokerServer
from .sandbox_protocol import SandboxExecutionRequest
from .storage import DurableStore
from .workspace import WorkspaceMaterializer, WorkspaceRegistry

__all__ = [
    "ApprovedExecutionTarget", "ArtifactRegistry", "BrokerReadiness", "CapabilityDefinition", "CapabilityRegistry", "CrunCommandFactory",
    "DirectCrunBackend", "DirectCrunPolicy", "DriverResult", "DurableStore", "EffectClass", "ErrorCode", "ExecutableIdentity", "KernelError",
    "LinuxContainmentProbe", "NativeExecutionKernel", "OperationContext", "OperationContextBroker", "OperationState", "ProcessPlan", "ReadinessReport",
    "ReplayClass", "ResourcePolicy", "RuntimeArtifactMount", "SandboxCollection", "SandboxExecutionRequest", "SandboxStatus", "StdinDescriptor",
    "UnixSandboxBrokerClient", "UnixSandboxBrokerServer", "WorkspaceMaterializer", "WorkspaceRegistry",
]
