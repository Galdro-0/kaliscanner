"""
SSLScan Module
"""
import logging
import os
import re
from typing import Dict, Any, List
from utils.runner import run_command

logger = logging.getLogger("kaliscanner")

def run_sslscan(target: str, output_dir: str, config: Dict[str, Any]) -> Dict[str, Any]:
    """
    Runs sslscan to check for weak ciphers and protocols.

    Args:
        target: The target IP or hostname.
        output_dir: Directory to save output.
        config: Configuration dictionary.

    Returns:
        A dictionary with SSL findings.
    """
    sslscan_path = config.get("tools_paths", {}).get("sslscan", "sslscan")
    
    # Sanitize target
    if "://" in target:
        target = target.split("://")[1].split("/")[0]
    
    # Add port if not present, default to 443
    if ":" not in target:
        target = f"{target}:443"

    logger.info(f"Starting sslscan on {target}...")
    
    output_file = os.path.join(output_dir, "sslscan_report.txt")
    cmd = f"{sslscan_path} --no-colour {target}"

    rc, stdout, stderr = run_command(cmd, timeout=config.get("timeouts", {}).get("sslscan", 300))

    try:
        with open(output_file, "w", encoding="utf-8") as f:
            f.write(stdout)
            f.write("\n--- STDERR ---\n")
            f.write(stderr)
    except Exception as e:
        logger.error(f"Failed to write sslscan log: {e}")

    if rc != 0 and "connect: Connection refused" in stderr:
        logger.warning(f"SSLScan failed: Connection refused on {target}. Likely no SSL/TLS.")
        return {"error": "Connection refused", "raw_stderr": stderr}
    elif rc != 0:
        logger.error(f"SSLScan failed. RC: {rc}\nStderr: {stderr}")
        return {"error": "SSLScan failed", "raw_stderr": stderr}

    logger.info("SSLScan complete. Parsing results...")
    results = {
        "vulnerabilities": [],
        "raw_log": output_file
    }

    # Basic parsing for weak protocols
    if re.search(r"SSLv2.*(enabled)", stdout, re.IGNORECASE):
        results["vulnerabilities"].append({
            "severity": "high",
            "cwe": "CWE-326", # Inadequate Encryption Strength
            "title": "SSLv2 Enabled",
            "description": "The server supports the insecure SSLv2 protocol.",
            "source_tool": "sslscan"
        })
    if re.search(r"SSLv3.*(enabled)", stdout, re.IGNORECASE):
        results["vulnerabilities"].append({
            "severity": "high",
            "cwe": "CWE-326",
            "title": "SSLv3 Enabled (POODLE)",
            "description": "The server supports the insecure SSLv3 protocol, which is vulnerable to POODLE.",
            "source_tool": "sslscan"
        })
    if re.search(r"TLSv1.0.*(enabled)", stdout, re.IGNORECASE):
        results["vulnerabilities"].append({
            "severity": "medium",
            "cwe": "CWE-326",
            "title": "TLSv1.0 Enabled",
            "description": "The server supports the outdated TLSv1.0 protocol.",
            "source_tool": "sslscan"
        })
    if re.search(r"TLSv1.1.*(enabled)", stdout, re.IGNORECASE):
        results["vulnerabilities"].append({
            "severity": "medium",
            "cwe": "CWE-326",
            "title": "TLSv1.1 Enabled",
            "description": "The server supports the outdated TLSv1.1 protocol.",
            "source_tool": "sslscan"
        })

    return results