"""
Nmap Scanner Module
"""
import logging
import os
import re
from typing import Dict, Any, List
from utils.runner import run_command

logger = logging.getLogger("kaliscanner")

def run_nmap(target: str, output_dir: str, mode: str, config: Dict[str, Any]) -> Dict[str, Any]:
    """
    Runs an nmap scan.

    Args:
        target: The target IP or hostname.
        output_dir: Directory to save nmap output files.
        mode: 'fast', 'balanced', or 'deep'.
        config: Configuration dictionary.

    Returns:
        A dictionary with nmap results.
    """
    nmap_path = config.get("tools_paths", {}).get("nmap", "nmap")
    
    # Sanitize target: nmap doesn't like http(s)://
    if "://" in target:
        target = target.split("://")[1].split("/")[0]

    logger.info(f"Starting nmap {mode} scan on {target}...")
    
    base_cmd = f"{nmap_path} -T4"
    if mode == "fast":
        cmd = f"{base_cmd} -F"  # Fast scan (top 100 ports)
    elif mode == "balanced":
        cmd = f"{base_cmd} -sV -p-" # Service version detection on all ports
    else: # deep
        cmd = f"{base_cmd} -A -p-" # OS detection, version detection, script scanning, traceroute

    # Output to all formats for later review
    output_base = os.path.join(output_dir, f"nmap_{mode}")
    cmd += f" -oN {output_base}.nmap -oG {output_base}.grep -oX {output_base}.xml {target}"

    rc, stdout, stderr = run_command(cmd, timeout=config.get("timeouts", {}).get("nmap", 1800))

    if rc != 0:
        logger.error(f"Nmap scan failed. RC: {rc}\nStderr: {stderr}")
        return {"error": "Nmap scan failed", "raw_stderr": stderr}

    logger.info("Nmap scan complete. Parsing results...")
    results = {
        "open_ports": [],
        "vulnerabilities": [],
        "raw_files": {
            "nmap": f"{output_base}.nmap",
            "grep": f"{output_base}.grep",
            "xml": f"{output_base}.xml"
        }
    }
    
    # Parse the grepable output for open ports
    try:
        with open(f"{output_base}.grep", "r", encoding="utf-8") as f:
            for line in f:
                if "Ports:" in line and "open" in line:
                    # Example: 80/open/tcp//http//nginx 1.18.0 (Ubuntu)/
                    matches = re.findall(r"(\d+)\/(\w+)\/(\w+)\/\/([\w-]+)\/\/(.*?)\/", line)
                    for m in matches:
                        results["open_ports"].append({
                            "port": int(m[0]),
                            "state": m[1],
                            "protocol": m[2],
                            "service": m[3],
                            "version": m[4].strip()
                        })
    except Exception as e:
        logger.error(f"Failed to parse nmap grepable file: {e}")
        results["error"] = "Failed to parse nmap output"

    # In a real tool, we would parse the .xml with an XML parser for more detail
    # and check nmap script (.nse) results for vulnerabilities.
    # For this example, we'll add a placeholder vuln if 'http' is open.
    if any(p["service"] == "http" for p in results["open_ports"]):
        results["vulnerabilities"].append({
            "severity": "info",
            "cwe": "CWE-200", # Information Exposure
            "title": "Web Server Exposed",
            "description": "Nmap identified an HTTP server. This is the primary attack surface.",
            "source_tool": "nmap"
        })

    return results