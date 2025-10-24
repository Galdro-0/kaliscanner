"""
Directory Scanning Module (using dirsearch)
"""
import logging
import os
import re
from typing import Dict, Any, List
from utils.runner import run_command

logger = logging.getLogger("kaliscanner")

def run_dirscan(target: str, output_dir: str, mode: str, config: Dict[str, Any]) -> Dict[str, Any]:
    """
    Runs dirsearch for directory enumeration.

    Args:
        target: The target URL.
        output_dir: Directory to save output.
        mode: 'fast', 'balanced', or 'deep'.
        config: Configuration dictionary.

    Returns:
        A dictionary with discovered endpoints.
    """
    dirsearch_path = config.get("tools_paths", {}).get("dirsearch", "dirsearch")
    wordlists = config.get("wordlists", {})
    
    # Select wordlist based on mode
    if mode == "fast":
        wordlist = wordlists.get("dir_small", "/usr/share/wordlists/dirb/common.txt")
        threads = 10
    elif mode == "balanced":
        wordlist = wordlists.get("dir_medium", "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt")
        threads = 25
    else: # deep
        wordlist = wordlists.get("dir_large", "/usr/share/wordlists/dirbuster/directory-list-2.3-big.txt")
        threads = 40

    if not os.path.exists(wordlist):
        logger.warning(f"Wordlist not found: {wordlist}. Defaulting to dirsearch internal.")
        wordlist_cmd = ""
    else:
        wordlist_cmd = f"-w {wordlist}"

    logger.info(f"Starting dirsearch {mode} scan on {target}...")
    
    output_file = os.path.join(output_dir, "dirsearch_report.txt")
    
    # Use --plain-text-report for easy parsing
    cmd = (
        f"{dirsearch_path} -u {target} {wordlist_cmd} -t {threads} "
        f"--plain-text-report={output_file} --force-recursive"
    )

    rc, stdout, stderr = run_command(cmd, timeout=config.get("timeouts", {}).get("dirscan", 1800))

    if rc != 0:
        logger.error(f"Dirsearch scan failed. RC: {rc}\nStderr: {stderr}")
        return {"error": "Dirsearch scan failed", "raw_stderr": stderr}

    logger.info("Dirsearch scan complete. Parsing results...")
    results = {
        "endpoints": [],
        "raw_log": output_file,
    }

    # Parse the plain text report
    try:
        with open(output_file, "r", encoding="utf-8") as f:
            for line in f:
                # Look for lines like: 200 -   50B - /index.html
                if re.match(r"^\d{3}\s+-\s+", line):
                    parts = line.split(" - ")
                    if len(parts) >= 3:
                        endpoint = parts[2].strip()
                        if endpoint:
                            results["endpoints"].append(endpoint)
    except Exception as e:
        logger.error(f"Failed to parse dirsearch report: {e}")
        results["error"] = "Failed to parse dirsearch output"
    
    results["endpoints"] = sorted(list(set(results["endpoints"])))
    return results