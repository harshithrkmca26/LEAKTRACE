"""Interactive foreground mode for validation and troubleshooting."""

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
import threading

from sentinel_agent.collector import AgentRunner
from sentinel_agent.config import load_config


def _configure_logging(path: Path, *, console: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handlers: list[logging.Handler] = [RotatingFileHandler(path, maxBytes=5_000_000, backupCount=5, encoding="utf-8")]
    if console:
        handlers.append(logging.StreamHandler())
    logging.basicConfig(level=logging.INFO, handlers=handlers, format="%(asctime)s %(levelname)s %(message)s")


def main() -> None:
    config = load_config()
    _configure_logging(config.log_path, console=True)
    stop_event = threading.Event()
    try:
        AgentRunner(config).run(stop_event)
    except KeyboardInterrupt:
        stop_event.set()
