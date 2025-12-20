import time
import logging
from collections import defaultdict, deque
from typing import List, Dict, Optional
from .schemas import Event, ActionProposal, ActionType

logger = logging.getLogger(__name__)

class PolicyEngine:
    def __init__(self, config: Dict):
        self.config = config.get("policy", {})
        self.allowlist = set(self.config.get("allowlist", []))
        self.thresholds = self.config.get("thresholds", {})
        self.ttl_steps = self.config.get("ttl_steps", [600, 3600, 86400])
        
        # IP -> deque of (timestamp, sid)
        self.history = defaultdict(lambda: deque())
        # IP -> escalation level index
        self.escalation = defaultdict(int)

    def is_allowed(self, ip: str) -> bool:
        return ip in self.allowlist

    def evaluate(self, event: Event) -> Optional[ActionProposal]:
        """Evaluates an event and determines if an action is required."""
        src_ip = event.src_addr
        
        if self.is_allowed(src_ip):
            logger.debug(f"IP {src_ip} is in allowlist. Ignoring.")
            return None

        now = time.time()
        window = self.thresholds.get("window_seconds", 60)
        limit = self.thresholds.get("default_limit", 5)

        # Add current event to history
        self.history[src_ip].append((now, event.sid))

        # Clear old events
        while self.history[src_ip] and self.history[src_ip][0][0] < now - window:
            self.history[src_ip].popleft()

        # Check threshold
        if len(self.history[src_ip]) >= limit:
            return self._propose_ban(src_ip, list(self.history[src_ip]))

        return None

    def _propose_ban(self, ip: str, evidence_data: List) -> ActionProposal:
        """Creates a BAN_IP proposal with escalated TTL."""
        level = self.escalation[ip]
        ttl = self.ttl_steps[min(level, len(self.ttl_steps) - 1)]
        
        # Advance escalation for next time
        self.escalation[ip] = min(level + 1, len(self.ttl_steps) - 1)
        
        reason = f"Threshold reached: {len(evidence_data)} alerts in configured window."
        
        return ActionProposal(
            action=ActionType.BAN_IP,
            target_ip=ip,
            ttl=ttl,
            reason=reason,
            # For simplicity in this demo, we're not passing the full Event objects back here 
            # unless specifically needed, but the schema allows it.
            evidence=[] 
        )

    def reset_escalation(self, ip: str):
        """Resets the escalation level for an IP (e.g., after a long period of silence)."""
        if ip in self.escalation:
            del self.escalation[ip]
