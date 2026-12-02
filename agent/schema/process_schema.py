import uuid
import socket
import platform
from datetime import datetime, timezone
from dataclasses import dataclass, field, asdict
from typing import Optional, List, Dict, Any
from enum import Enum

class EventCategory(str, Enum):
    PROCESS = "process"

class EventOutcome(str, Enum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"

class Severity(str, Enum):
    INFO     = "info"
    LOW      = "low"
    MEDIUM   = "medium"
    HIGH     = "high"
    CRITICAL = "critical"

@dataclass
class ProcessEvent:
    # --- Core Metadata ---
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"))
    category: str = EventCategory.PROCESS
    action: str = ""
    outcome: str = EventOutcome.UNKNOWN
    severity: str = Severity.INFO
    collector: str = "process_monitor"
    tags: List[str] = field(default_factory=list)
    notes: Optional[str] = None

    # --- Flattened Process Context (No nesting) ---
    process_pid: Optional[int] = None
    process_ppid: Optional[int] = None
    process_name: Optional[str] = None
    process_executable: Optional[str] = None
    process_command_line: Optional[str] = None
    process_working_dir: Optional[str] = None
    process_start_time: Optional[str] = None
    process_user: Optional[str] = None
    process_cpu_percent: Optional[float] = None
    process_memory_rss_mb: Optional[float] = None
    process_sha256: Optional[str] = None

    # --- Threat Intelligence Context ---
    risk_score: Optional[float] = None
    anomaly: Optional[bool] = None
    ioc_match: Optional[str] = None
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert to plain key-value dict, dropping nulls and resolving Enums/dates."""
        def clean(obj):
            if isinstance(obj, dict):
                return {k: clean(v) for k, v in obj.items() if v is not None}
            elif isinstance(obj, list):
                return [clean(i) for i in obj]
            elif isinstance(obj, datetime):
                return obj.isoformat()
            elif isinstance(obj, Enum):
                return obj.value
            return obj
        return clean(asdict(self))