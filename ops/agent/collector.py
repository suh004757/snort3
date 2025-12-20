import json
import os
import time
import logging
from typing import Generator, Dict, Any
from .schemas import Event

logger = logging.getLogger(__name__)

class AlertCollector:
    def __init__(self, log_path: str, poll_interval: float = 1.0):
        self.log_path = log_path
        self.poll_interval = poll_interval
        self._stop_requested = False

    def tail_f(self) -> Generator[str, None, None]:
        """Tails the alert file, handling rotations."""
        while not self._stop_requested:
            if not os.path.exists(self.log_path):
                logger.warning(f"Log file {self.log_path} not found. Waiting...")
                time.sleep(self.poll_interval)
                continue

            with open(self.log_path, 'r') as f:
                # Start at the end of the file initially if desired, 
                # but for IDS we usually want to process everything or start from now.
                # f.seek(0, os.SEEK_END) 
                
                inode = os.fstat(f.fileno()).st_ino
                while not self._stop_requested:
                    line = f.readline()
                    if not line:
                        # Check for rotation
                        try:
                            if os.stat(self.log_path).st_ino != inode:
                                logger.info("Log rotation detected.")
                                break
                        except FileNotFoundError:
                            logger.warning("Log file disappeared.")
                            break
                        
                        time.sleep(self.poll_interval)
                        continue
                    yield line

    def normalize(self, raw_line: str) -> Optional[Event]:
        """Parses a raw JSON line into an Event object."""
        try:
            data = json.loads(raw_line)
            return Event(
                timestamp=data.get("timestamp", ""),
                src_addr=data.get("src_addr", "0.0.0.0"),
                src_port=data.get("src_port"),
                dst_addr=data.get("dst_addr", "0.0.0.0"),
                dst_port=data.get("dst_port"),
                proto=data.get("proto", "UNK"),
                gid=data.get("gid", 0),
                sid=data.get("sid", 0),
                rev=data.get("rev", 0),
                msg=data.get("msg", ""),
                priority=data.get("priority", 0),
                pkt_num=data.get("pkt_num", 0),
                action=data.get("action", "allow"),
                raw_data=data
            )
        except json.JSONDecodeError:
            logger.error(f"Failed to decode JSON line: {raw_line}")
            return None
        except Exception as e:
            logger.error(f"Unexpected error normalizing event: {e}")
            return None

    def stop(self):
        self._stop_requested = True
