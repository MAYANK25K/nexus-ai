"""Settings for LangSmith tracing, all from the environment. Nothing is sent unless gate.py finds a yes everywhere."""
import os
from dataclasses import dataclass, field
from enum import Enum


class TenantPolicy(str, Enum):
    OFF = "off"  # nothing is sent, the default
    METADATA_ONLY = "metadata_only"  # names and times, no inputs or outputs
    REDACTED_CONTENT = "redacted_content"  # also inputs and outputs, with every text replaced by its length and a hash


@dataclass(frozen=True)
class LangSmithSettings:
    environment: str = "local"  # local, ci, staging or production
    api_url: str = "https://api.smith.langchain.com"
    api_key: str = field(default="", repr=False)
    sampling_rate: float = 0.0
    pseudonym_key: bytes = field(default=b"", repr=False)  # see tenant_pseudonym()

    @classmethod
    def from_env(cls) -> "LangSmithSettings":
        return cls(
            environment=os.environ.get("NEXUS_ENV", "local"),
            api_url=os.environ.get("NEXUS_LANGSMITH_URL", "https://api.smith.langchain.com"),
            api_key=os.environ.get("NEXUS_LANGSMITH_API_KEY", ""),
            sampling_rate=float(os.environ.get("NEXUS_LANGSMITH_SAMPLING", "0")),
            pseudonym_key=os.environ.get("NEXUS_LANGSMITH_PSEUDONYM_KEY", "").encode(),
        )
