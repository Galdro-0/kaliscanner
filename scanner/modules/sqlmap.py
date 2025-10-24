"""
SQLMap Scanner Module
"""
import logging
import os
import re
from typing import Dict, Any, List
from utils.runner import run_command

logger = logging.getLogger("kaliscanner")

def run_sqlmap(target: str, output_dir: str, config: Dict[str, Any], is_audit: bool) -> Dict[str, Any]:
    """
    Runs sqlmap (only if --unsafe is specified).

    Args:
        target: The target URL (potentially with parameters).
        output_dir: Directory to save sqlmap output.
        config: Configuration dictionary.
        is_audit: If True, use more limited settings.

    Returns:
        A dictionary with sqlmap findings.
    """
    sqlmap_path = config.get("tools_paths", {}).get("sqlmap", "sqlmap")
    
    logger.warning(f"Starting UNSAFE sqlmap scan on {target}...")
    
    # --batch: run non-interactively
    # --level=1 --risk=1: default, safe-ish tests
    # --random-agent: use a random user agent
    cmd = (
        f"{sqlmap_path} -u \"{target}\" --batch --random-agent "
        f"--output-dir=\"{output_dir}\""
    )
    
    if is_audit:
        # For audit, just check for vulnerability, don't dump
        cmd += " --level=1 --risk=1 --smart"
        timeout = config.get("timeouts", {}).get("sqlmap_audit", 300)
    else:
        # For deep mode, be more thorough
        cmd += " --level=3 --risk=2"
        timeout = config.get("timeouts", {}).get("sqlmap_deep", 3600)


    rc, stdout, stderr = run_command(cmd, timeout=timeout)

    # sqlmap stdout is very verbose, log only key parts
    logger.info(f"SQLMap scan complete for {target}.")

    results = {
        "vulnerabilities": [],
        "raw_stdout_snippet": stdout[:1000] + "...",
        "output_path": output_dir
    }

    # Parse stdout for findings
    if "is vulnerable" in stdout.lower() or "might be injectable" in stdout.lower():
        logger.info(f"SQLMap found potential SQLi at {target}")
        
        # Try to find the injectable parameter
        param_match = re.search(r"parameter '(.*?)' is vulnerable", stdout)
        param = param_match.group(1) if param_match else "Unknown"
        
        results["vulnerabilities"].append({
            "severity": "critical",
            "cwe": "CWE-89", # SQL Injection
            "title": f"SQL Injection identified",
            "description": f"sqlmap detected a potential SQL injection vulnerability at {target}. Parameter: {param}.",
            "source_tool": "sqlmap"
        })
    
    if rc != 0:
        logger.warning(f"SQLMap finished with non-zero RC: {rc}. This may be normal.")

    return results