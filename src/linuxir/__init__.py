"""LinuxIR Agent — multi-agent Linux DFIR triage with architectural evidence guardrails."""

import logging

__version__ = "0.1.0"

# Library convention: modules log via ``logging.getLogger(__name__)``; the application
# (the CLI, the web server, or an embedding program) decides where records go.
logging.getLogger(__name__).addHandler(logging.NullHandler())
