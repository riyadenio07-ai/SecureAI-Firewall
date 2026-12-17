"""Chooses which engine the backend uses.

SECUREAI_ENGINE=auto   (default) use the real engine if it exists, else the stub
SECUREAI_ENGINE=real   must use the real engine (error if missing)
SECUREAI_ENGINE=stub   always use the stub
"""

import os
import sys
from pathlib import Path
from typing import Callable


VALID_ENGINE_MODES = ("auto", "real", "stub")


def load_engine() -> tuple[Callable[[str], dict], str]:
    """Return (analyze_prompt_function, mode) where mode is 'real' or 'stub'."""
    mode = os.getenv("SECUREAI_ENGINE", "auto").strip().lower()
    if mode not in VALID_ENGINE_MODES:
        raise ValueError(
            "Invalid SECUREAI_ENGINE=%r. Valid options are: 'auto', 'real', 'stub'."
            % mode
        )
    if mode in ("real", "auto"):
        repo_root = Path(__file__).resolve().parent.parent
        for folder_name in ("ai-engine", "AI engine"):
            engine_folder = repo_root / folder_name
            if engine_folder.is_dir():
                engine_path = str(engine_folder)
                if engine_path not in sys.path:
                    sys.path.insert(0, engine_path)
                break
        try:
            from engine import analyze_prompt  # the ai-engine package

            return analyze_prompt, "real"
        except ImportError:
            if mode == "real":
                raise
    if mode == "stub":
        print("[SecureAI] SECUREAI_ENGINE=stub - using the STUB engine.")
    else:
        print("[SecureAI] Real AI engine not found - using the STUB engine.")
    from stub_engine import analyze_prompt

    return analyze_prompt, "stub"
