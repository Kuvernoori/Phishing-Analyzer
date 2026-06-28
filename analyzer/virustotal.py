import base64
import time
import requests
from dataclasses import dataclass, field
from typing import Optional

VT_BASE = "https://www.virustotal.com/api/v3/"

RATE_LIMIT_DELAY = 15

@dataclass
class VTResult:
    indicator: str
    indicator_type: str
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    total_engines: int = 0
    last_analysis_date: str = ""
    community_score: int = 0
    error: Optional[str] = None
    engine_details: dict = field(default_factory=dict)

    @property
    def is_malicious(self) -> bool:
        return self.malicious >= 3

    @property
    def verdict(self) -> str:
        if self.error:
            return f"Error: {self.error}"
        if self.malicious >= 5:
            return "Malicious"
        if self.malicious >= 2 or self.suspicious >= 3:
            return "Suspicious"
        if self.malicious == 1:
            return "Possibly Suspicious"
        return "Clean"
