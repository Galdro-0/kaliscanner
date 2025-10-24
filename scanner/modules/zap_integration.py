"""
OWASP ZAP Integration Module
Uses the zapv2 Python API.
"""
import logging
import os
import time
from typing import Dict, Any, List

logger = logging.getLogger("kaliscanner")

try:
    from zapv2 import ZAPv2
except ImportError:
    logger.warning("ZAP API client (zapv2) not found. ZAP integration will be disabled.")
    logger.warning("Install with: pip install python-owasp-zap-v2.4")
    ZAPv2 = None # type: ignore

def check_zap_running(api_key: str, proxy: str) -> bool:
    """Checks if the ZAP API is reachable."""
    if ZAPv2 is None:
        return False
        
    try:
        proxies = {'http': proxy, 'https': proxy}
        zap = ZAPv2(apikey=api_key, proxies=proxies)
        version = zap.core.version
        logger.info(f"Connected to OWASP ZAP version: {version}")
        return True
    except Exception as e:
        logger.warning(f"Could not connect to ZAP API at {proxy}: {e}")
        return False

def run_zap_spider(target: str, api_key: str, proxy: str, output_dir: str) -> Dict[str, Any]:
    """
    Runs the ZAP spider against the target.

    Args:
        target: The target URL.
        api_key: The ZAP API key.
        proxy: The ZAP proxy address (e.g., http://127.0.0.1:8080).
        output_dir: Directory to save results.

    Returns:
        A dictionary with discovered endpoints.
    """
    if ZAPv2 is None:
        raise ImportError("ZAP client (zapv2) is not installed.")
        
    proxies = {'http': proxy, 'https': proxy}
    zap = ZAPv2(apikey=api_key, proxies=proxies)

    logger.info(f"Starting ZAP spider for target: {target}")
    
    # Start the spider
    try:
        scan_id = zap.spider.scan(target)
    except Exception as e:
        logger.error(f"Failed to start ZAP spider: {e}")
        return {"error": str(e), "endpoints": []}
        
    # Poll for status
    while int(zap.spider.status(scan_id)) < 100:
        logger.debug(f"ZAP spider status: {zap.spider.status(scan_id)}%")
        time.sleep(2)

    logger.info("ZAP spider complete. Fetching results...")
    
    # Get results
    results = zap.spider.results(scan_id)
    endpoints = sorted(list(set(results)))
    
    output_file = os.path.join(output_dir, "zap_spider_links.txt")
    try:
        with open(output_file, "w", encoding="utf-8") as f:
            for link in endpoints:
                f.write(link + "\n")
    except Exception as e:
        logger.error(f"Failed to write ZAP spider log: {e}")

    return {
        "endpoints": endpoints,
        "raw_log": output_file
    }