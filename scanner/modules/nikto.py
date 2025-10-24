"""
Nikto Scanner Module
"""
import logging
import os
import re
from typing import Dict, Any, List
from utils.runner import run_command

logger = logging.getLogger("kaliscanner")

# Simple mapping from Nikto+ text to severity
def get_severity(line: str) -> str:
    line_lower = line.lower()
    if "osvdb-" in line_lower or "vulnerable" in line_lower:
        return "high"
    if "outdated" in line_lower or "directory indexing" in line_lower:
        return "medium"
    if "allowed" in line_lower or "header" in line_lower:
        return "low"
    return "info"

def run_nikto(target: str, output_dir: str, config: Dict[str, Any]) -> Dict[str, Any]:
    """
    Runs a Nikto scan.

    Args:
        target: The target URL.
        output_dir: Directory to save output.
        config: Configuration dictionary.

    Returns:
        A dictionary with Nikto findings.
    """
    nikto_path = config.get("tools_paths", {}).get("nikto", "nikto")
    
    logger.info(f"Starting Nikto scan on {target}...")
    
    output_file = os.path.join(output_dir, "nikto_report.txt")
    
    # -Format txt: plain text output
    # -nointeractive: disable interactive features
    # -Nossl: disable ssl checks (sslscan does this)
    cmd = f"{nikto_path} -h {target} -Format txt -o {output_file} -nointeractive -Nossl"

    rc, stdout, stderr = run_command(cmd, timeout=config.get("timeouts", {}).get("nikto", 1200))

    if rc != 0:
        logger.error(f"Nikto scan failed. RC: {rc}\nStdout: {stdout}\nStderr: {stderr}")
        # Nikto often returns non-zero even on success, so we check stdout
        if "0 error(s)" not in stdout and "No errors" not in stdout:
             return {"error": "Nikto scan failed", "raw_stderr": stderr, "raw_stdout": stdout}

    logger.info("Nikto scan complete. Parsing results...")
    results = {
        "vulnerabilities": [],
        "raw_log": output_file
    }

    # Parse the text report
    try:
        with open(output_file, "r", encoding="utf-8") as f:
            for line in f:
                # Nikto findings start with a '+'
                if line.startswith("+"):
                    line = line.strip("+ ").strip()
                    
                    # Try to find an OSVDB/CWE
                    cwe = "CWE-200" # Default: Info Exposure
                    osvdb_match = re.search(r"(OSVDB-\d+):", line)
                    if osvdb_match:
                        title = osvdb_match.group(1)
                    else:
                        title = line.split(":")[0]
                    
                    results["vulnerabilities"].append({
                        "severity": get_severity(line),
                        "cwe": cwe,
                        "title": title,
                        "description": line,
                        "source_tool": "nikto"
                    })
    except Exception as e:
        logger.error(f"Failed to parse Nikto report: {e}")
        results["error"] = "Failed to parse Nikto output"

    return results