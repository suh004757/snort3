import subprocess
import logging
from typing import Optional
from .schemas import ActionProposal, ActionType

logger = logging.getLogger(__name__)

class NftEnforcer:
    def __init__(self, config: Dict):
        self.config = config.get("enforcement", {}).get("nftables", {})
        self.agent_config = config.get("agent", {})
        self.dry_run = self.agent_config.get("dry_run", True)
        
        self.table = self.config.get("table_name", "snort3_ops")
        self.set_name = self.config.get("set_name", "blocked_ips")

    def execute(self, proposal: ActionProposal):
        """Executes an action proposal."""
        if proposal.action == ActionType.BAN_IP:
            self._ban_ip(proposal.target_ip, proposal.ttl)
        else:
            logger.info(f"Action {proposal.action} received, but no execution logic defined.")

    def _ban_ip(self, ip: str, ttl: int):
        """Adds an IP to the nftables set with a timeout."""
        # Command: nft add element <family> <table> <set> { <ip> timeout <ttl>s }
        # Assuming inet family for both IPv4/IPv6 support if configured
        cmd = [
            "nft", "add", "element", "inet", self.table, self.set_name,
            f"{{ {ip} timeout {ttl}s }}"
        ]
        
        cmd_str = " ".join(cmd)
        
        if self.dry_run:
            logger.info(f"[DRY-RUN] Would execute: {cmd_str}")
            return

        try:
            logger.info(f"Executing: {cmd_str}")
            # In a real environment, this needs root/sudo or appropriate capabilities
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            logger.debug(f"nft output: {result.stdout}")
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to execute nft command: {e.stderr}")
        except Exception as e:
            logger.error(f"Unexpected error executing enforcer: {e}")

    def setup_table(self):
        """Initializes the nftables table and set if they don't exist."""
        # This is a basic setup. In production, this might be handled by the installer.
        commands = [
            ["nft", "add", "table", "inet", self.table],
            ["nft", "add", "set", "inet", self.table, self.set_name, "{ type ipv4_addr; flags timeout; }"],
            # You'd also need a rule to actually drop traffic from this set
            # nft add rule inet snort3_ops input ip saddr @blocked_ips drop
        ]
        
        for cmd in commands:
            cmd_str = " ".join(cmd)
            if self.dry_run:
                logger.info(f"[DRY-RUN] Setup: {cmd_str}")
                continue
            
            try:
                subprocess.run(cmd, check=True)
            except Exception as e:
                logger.warning(f"Setup command failed (might already exist): {cmd_str} -> {e}")
