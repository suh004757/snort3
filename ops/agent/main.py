import os
import sys
import logging
import argparse
import yaml
from .collector import AlertCollector
from .policy_engine import PolicyEngine
from .enforcer import NftEnforcer

def setup_logging(level_name: str):
    level = getattr(logging, level_name.upper(), logging.INFO)
    logging.basicConfig(
        level=level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )

def main():
    parser = argparse.ArgumentParser(description="Snort3 Ops Self-Healing Agent")
    parser.add_argument("--config", default=os.path.join(os.path.dirname(__file__), "config.yaml"), help="Path to config.yaml")
    parser.add_argument("--dry-run", action="store_true", help="Enable dry-run mode (overrides config)")
    args = parser.parse_args()

    # Load Config
    try:
        with open(args.config, 'r') as f:
            config = yaml.safe_load(f)
    except Exception as e:
        print(f"Error loading config: {e}")
        sys.exit(1)

    if args.dry_run:
        config['agent']['dry_run'] = True

    setup_logging(config.get('agent', {}).get('log_level', 'INFO'))
    logger = logging.getLogger("agent.main")
    logger.info("Starting Snort3 Ops Agent...")

    # Initialize Components
    collector = AlertCollector(
        log_path=config['snort']['alert_log_path'],
        poll_interval=config['snort'].get('check_interval', 1.0)
    )
    policy = PolicyEngine(config)
    enforcer = NftEnforcer(config)

    # Setup Firewall Environment
    enforcer.setup_table()

    # Main Event Loop
    try:
        logger.info(f"Tailing alerts from {collector.log_path}...")
        for line in collector.tail_f():
            event = collector.normalize(line)
            if not event:
                continue

            logger.debug(f"Received Event: {event.sid} from {event.src_addr}")
            
            proposal = policy.evaluate(event)
            if proposal:
                logger.info(f"Policy Action Proposed: {proposal.action} for {proposal.target_ip} (TTL: {proposal.ttl}s)")
                enforcer.execute(proposal)

    except KeyboardInterrupt:
        logger.info("Shutting down...")
        collector.stop()
    except Exception as e:
        logger.exception(f"Fatal error in agent loop: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
