"""Windows Service wrapper with ordinary SCM start/stop and local logs only."""

import logging
from logging.handlers import RotatingFileHandler
import threading

import servicemanager
import win32event
import win32service
import win32serviceutil

from sentinel_agent.collector import AgentRunner
from sentinel_agent.config import load_config


class SentinelAgentService(win32serviceutil.ServiceFramework):
    _svc_name_ = "SentinelEndpointAgent"
    _svc_display_name_ = "SENTINEL Endpoint Security Monitor"
    _svc_description_ = "Visible, authorized Windows Security event collector for SENTINEL."

    def __init__(self, args):
        super().__init__(args)
        self.stop_handle = win32event.CreateEvent(None, 0, 0, None)
        self.stop_event = threading.Event()

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        self.stop_event.set()
        win32event.SetEvent(self.stop_handle)

    def SvcDoRun(self):
        config = load_config()
        config.log_path.parent.mkdir(parents=True, exist_ok=True)
        logging.basicConfig(
            level=logging.INFO,
            handlers=[RotatingFileHandler(config.log_path, maxBytes=5_000_000, backupCount=5, encoding="utf-8")],
            format="%(asctime)s %(levelname)s %(message)s",
        )
        servicemanager.LogInfoMsg("SENTINEL Endpoint Security Monitor started")
        AgentRunner(config).run(self.stop_event)


if __name__ == "__main__":
    win32serviceutil.HandleCommandLine(SentinelAgentService)
