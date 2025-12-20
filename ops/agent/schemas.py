from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, List, Dict, Any

class ActionType(Enum):
    BAN_IP = "BAN_IP"
    OBSERVE_ONLY = "OBSERVE_ONLY"
    NO_ACTION = "NO_ACTION"

@dataclass
class Event:
    timestamp: str
    src_addr: str
    src_port: Optional[int]
    dst_addr: str
    dst_port: Optional[int]
    proto: str
    gid: int
    sid: int
    rev: int
    msg: str
    priority: int
    pkt_num: int
    action: str  # Original Snort action (e.g., 'allow', 'alert')
    raw_data: Dict[str, Any] = field(default_factory=dict)

@dataclass
class ActionProposal:
    action: ActionType
    target_ip: str
    ttl: int  # Duration in seconds
    reason: str
    evidence: List[Event] = field(default_factory=list)

@dataclass
class Recommendation:
    type: str  # e.g., "RULE_OPTIMIZATION", "PERFORMANCE"
    target_sid: Optional[int]
    suggestion: str
    reasoning: str
    confidence: float
