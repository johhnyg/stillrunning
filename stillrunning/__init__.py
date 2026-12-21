"""
stillrunning - AI-powered supply chain security.
Blocks malicious packages at install AND import time.

Patent Pending - US Provisional Application filed April 12, 2026

Usage:
    stillrunning                  # first run: protects what it can, no questions
    stillrunning --install-hook   # Enable always-on import protection
    stillrunning --allow <pkg>    # Allow a blocked package
    stillrunning-scan <file>      # Static analysis scanner
    stillrunning-intercept        # npm/pip supply chain blocker
    pkl-inspector <file>          # Pickle file static analysis

Import Protection:
    import stillrunning.hook      # Activate for this session

2.17.0 removed the server monitor (stillrunning-guard, stillrunning-docker,
chat alerts); see CHANGELOG.
"""

__version__ = "2.16.0"
__author__ = "johhnyg"
__license__ = "MIT"

# Re-export main components
from .cli import main_cli
from .scan import main as scan_main, analyze_python_file, analyze_pickle_file
from .intercept import main as intercept_main
from .pkl_inspector import PklInspector, main as pkl_main
from .features import validate_token, has_feature, require_feature, TIER_FEATURES
from . import hook

__all__ = [
    "__version__",
    "main_cli",
    "scan_main",
    "analyze_python_file",
    "analyze_pickle_file",
    "intercept_main",
    "PklInspector",
    "pkl_main",
    "validate_token",
    "has_feature",
    "require_feature",
    "TIER_FEATURES",
    "hook",
]
