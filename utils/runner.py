"""
Safe subprocess execution wrapper.
"""

import logging
import shlex
import subprocess
from typing import Tuple

logger = logging.getLogger("kaliscanner")

def run_command(
    command: str, 
    timeout: int = 300
) -> Tuple[int, str, str]:
    """
    Safely executes a shell command, captures its output, and handles timeouts.
    
    Uses shell=False to prevent shell injection.

    Args:
        command: The command string to execute (e.g., "nmap -F example.com").
        timeout: Timeout in seconds.

    Returns:
        A tuple of (return_code, stdout, stderr).
        On timeout, return_code is -1.
    """
    logger.debug(f"Running command: {command}")
    
    try:
        # Use shlex.split to safely parse the command string into a list
        # This is critical for shell=False
        args = shlex.split(command)
        
        process = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,  # Don't raise exception on non-zero exit
            shell=False   # CRITICAL: Never use shell=True with un-sanitized input
        )
        
        if process.returncode != 0:
            logger.warning(
                f"Command failed (RC={process.returncode}): {command}\n"
                f"Stderr: {process.stderr[:500]}..."
            )
        else:
            logger.debug(f"Command succeeded: {command}")
            
        return (process.returncode, process.stdout, process.stderr)

    except subprocess.TimeoutExpired as e:
        logger.error(f"Command timed out ({timeout}s): {command}")
        return (-1, "", f"TimeoutExpired: Command '{e.cmd}' timed out after {e.timeout} seconds.")
    except FileNotFoundError as e:
        logger.error(f"Command not found: {e.filename}. Is it installed and in PATH?")
        return (-1, "", f"FileNotFoundError: Command '{e.filename}' not found.")
    except Exception as e:
        logger.critical(f"An unexpected error occurred running command: {command}\nError: {e}", exc_info=True)
        return (-1, "", f"Unexpected error: {e}")