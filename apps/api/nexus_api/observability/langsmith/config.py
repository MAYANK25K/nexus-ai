"""Settings for LangSmith tracing. Tracing is OFF unless every condition below says yes."""
import os
from dataclasses import dataclass, field
from enum import Enum


class TenantPolicy(str, Enum):
    OFF = "off"                        # nothing leaves (the default)
    METADATA_ONLY = "metadata_only"    # timings, status, versions, token counts
    REDACTED_CONTENT = "redacted_content"  # projected content after redaction


@dataclass(frozen=True)
class LangSmithSettings:
    environment: str = "local"         # local | ci | staging | production
    api_url: str = "https://api.smith.langchain.com"
    api_key: str = field(default="", repr=False)
    sampling_rate: float = 0.0
    pseudonym_key: bytes = field(default=b"", repr=False)         # secret used to turn a tenant ID into a pseudonym

    @classmethod
    def from_env(cls) -> "LangSmithSettings":
        return cls(
            environment=os.environ.get("NEXUS_ENV", "local"),
            api_url=os.environ.get("NEXUS_LANGSMITH_URL", "https://api.smith.langchain.com"),
            api_key=os.environ.get("NEXUS_LANGSMITH_API_KEY", ""),
            sampling_rate=float(os.environ.get("NEXUS_LANGSMITH_SAMPLING", "0")),
            pseudonym_key=os.environ.get("NEXUS_LANGSMITH_PSEUDONYM_KEY", "").encode(),
        )
