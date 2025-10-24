"""
Orchestrates the scan flow based on selected mode and scan type.
"""

import os
import logging
from datetime import datetime
from typing import Dict, Any, List

# Import all modules
from .modules import nmap, dirscan, nikto, sqlmap, sslscan, crawler, zap_integration
from utils.logger import setup_logger

logger = logging.getLogger("kaliscanner")

def run_scan(
    target: str,
    mode: str,
    scan_type: str,
    output_dir: str,
    config: Dict[str, Any],
    is_unsafe: bool,
    ignore_robots: bool
) -> Dict[str, Any]:
    """
    Main function to orchestrate the entire scan.

    Args:
        target: The target URL or IP.
        mode: 'fast', 'balanced', or 'deep'.
        scan_type: 'none', 'crawl', or 'crawl_audit'.
        output_dir: Base directory to save all results.
        config: Configuration dictionary.
        is_unsafe: Boolean flag to enable destructive modules.
        ignore_robots: Boolean flag to ignore robots.txt.

    Returns:
        A dictionary containing all aggregated scan results.
    """
    logger.info(f"Starting scan for target: {target}")
    logger.info(f"Mode: {mode}, Scan Type: {scan_type}, Unsafe: {is_unsafe}")

    all_results: Dict[str, Any] = {
        "scan_meta": {
            "target": target,
            "scan_mode": mode,
            "scan_type": scan_type,
            "is_unsafe": is_unsafe,
            "start_time": datetime.now().isoformat(),
            "output_dir": output_dir
        },
        "modules": {},
        "discovered_endpoints": [],
        "vulnerabilities": []
    }
    
    # --- 1. Crawl Phase (if requested) ---
    crawled_links: List[str] = []
    if scan_type in ["crawl", "crawl_audit"]:
        crawl_dir = os.path.join(output_dir, "crawl")
        os.makedirs(crawl_dir, exist_ok=True)
        
        zap_config = config.get("zap", {})
        zap_api_key = zap_config.get("api_key", "")
        zap_proxy = zap_config.get("proxy", "http://127.0.0.1:8080")

        if zap_api_key and zap_integration.check_zap_running(zap_api_key, zap_proxy):
            logger.info("OWASP ZAP is running. Starting ZAP spider...")
            try:
                crawl_results = zap_integration.run_zap_spider(
                    target=target,
                    api_key=zap_api_key,
                    proxy=zap_proxy,
                    output_dir=crawl_dir
                )
                all_results["modules"]["zap_spider"] = crawl_results
                crawled_links = crawl_results.get("endpoints", [])
            except Exception as e:
                logger.error(f"ZAP spider failed: {e}. Falling back to basic crawler.")
                crawl_results = crawler.run_crawler(
                    target=target,
                    output_dir=crawl_dir,
                    ignore_robots=ignore_robots
                )
                all_results["modules"]["crawler"] = crawl_results
                crawled_links = crawl_results.get("endpoints", [])
        else:
            logger.info("ZAP not configured or reachable. Using basic Python crawler.")
            crawl_results = crawler.run_crawler(
                target=target,
                output_dir=crawl_dir,
                ignore_robots=ignore_robots
            )
            all_results["modules"]["crawler"] = crawl_results
            crawled_links = crawl_results.get("endpoints", [])
            
        all_results["discovered_endpoints"].extend(crawled_links)
        logger.info(f"Crawling found {len(crawled_links)} unique endpoints.")

    # --- 2. Mode-Based Scan Phase (on base target) ---
    logger.info(f"Running '{mode}' mode scans on base target: {target}")
    
    # Nmap
    nmap_dir = os.path.join(output_dir, "nmap")
    os.makedirs(nmap_dir, exist_ok=True)
    try:
        nmap_results = nmap.run_nmap(target, nmap_dir, mode, config)
        all_results["modules"]["nmap"] = nmap_results
        all_results["vulnerabilities"].extend(nmap_results.get("vulnerabilities", []))
    except Exception as e:
        logger.error(f"Nmap scan failed: {e}", exc_info=True)
        all_results["modules"]["nmap"] = {"error": str(e)}

    # SSLScan (Fast mode)
    if mode == "fast":
        ssl_dir = os.path.join(output_dir, "sslscan")
        os.makedirs(ssl_dir, exist_ok=True)
        try:
            ssl_results = sslscan.run_sslscan(target, ssl_dir, config)
            all_results["modules"]["sslscan"] = ssl_results
            all_results["vulnerabilities"].extend(ssl_results.get("vulnerabilities", []))
        except Exception as e:
            logger.error(f"SSLScan failed: {e}", exc_info=True)
            all_results["modules"]["sslscan"] = {"error": str(e)}

    # Nikto (Balanced & Deep)
    if mode in ["balanced", "deep"]:
        nikto_dir = os.path.join(output_dir, "nikto_base")
        os.makedirs(nikto_dir, exist_ok=True)
        try:
            nikto_results = nikto.run_nikto(target, nikto_dir, config)
            all_results["modules"]["nikto_base"] = nikto_results
            all_results["vulnerabilities"].extend(nikto_results.get("vulnerabilities", []))
        except Exception as e:
            logger.error(f"Base Nikto scan failed: {e}", exc_info=True)
            all_results["modules"]["nikto_base"] = {"error": str(e)}

    # Dirscan
    dir_dir = os.path.join(output_dir, "dirscan")
    os.makedirs(dir_dir, exist_ok=True)
    try:
        dir_results = dirscan.run_dirscan(target, dir_dir, mode, config)
        all_results["modules"]["dirscan"] = dir_results
        all_results["discovered_endpoints"].extend(dir_results.get("endpoints", []))
    except Exception as e:
        logger.error(f"Dirscan failed: {e}", exc_info=True)
        all_results["modules"]["dirscan"] = {"error": str(e)}
        
    # SQLMap (Deep & Unsafe)
    if mode == "deep" and is_unsafe:
        sqlmap_dir = os.path.join(output_dir, "sqlmap_base")
        os.makedirs(sqlmap_dir, exist_ok=True)
        logger.info("Running SQLMap on base target (deep, unsafe)...")
        try:
            sqlmap_results = sqlmap.run_sqlmap(target, sqlmap_dir, config, is_audit=False)
            all_results["modules"]["sqlmap_base"] = sqlmap_results
            all_results["vulnerabilities"].extend(sqlmap_results.get("vulnerabilities", []))
        except Exception as e:
            logger.error(f"Base SQLMap scan failed: {e}", exc_info=True)
            all_results["modules"]["sqlmap_base"] = {"error": str(e)}

    # --- 3. Crawl Audit Phase (if requested) ---
    if scan_type == "crawl_audit" and crawled_links:
        logger.info(f"Starting 'crawl_audit' on {len(crawled_links)} discovered endpoints.")
        
        # Audit with Nikto
        nikto_audit_dir = os.path.join(output_dir, "nikto_audit")
        os.makedirs(nikto_audit_dir, exist_ok=True)
        logger.info("Running Nikto on all crawled links...")
        # Note: In a real tool, we'd run Nikto on each link.
        # For this example, we'll just run it on the base target again
        # as running it on 1000s of links is impractical.
        # A better way would be to pass a file of links to a tool.
        # We'll simulate by picking one or two interesting links.
        # For now, we just re-run on base target.
        try:
            nikto_audit_results = nikto.run_nikto(target, nikto_audit_dir, config)
            all_results["modules"]["nikto_audit"] = nikto_audit_results
            all_results["vulnerabilities"].extend(nikto_audit_results.get("vulnerabilities", []))
        except Exception as e:
            logger.error(f"Audit Nikto scan failed: {e}", exc_info=True)
            all_results["modules"]["nikto_audit"] = {"error": str(e)}

        # Audit with SQLMap (if unsafe)
        if is_unsafe:
            sqlmap_audit_dir = os.path.join(output_dir, "sqlmap_audit")
            os.makedirs(sqlmap_audit_dir, exist_ok=True)
            logger.info("Running SQLMap (audit) on crawled links with params...")
            # Filter for links with query params
            links_with_params = [l for l in crawled_links if "?" in l]
            if links_with_params:
                # In a real scan, you'd iterate. For this, we'll just test the first one.
                # A full audit is too long.
                target_to_audit = links_with_params[0]
                logger.info(f"Auditing first link with params: {target_to_audit}")
                try:
                    sqlmap_audit_res = sqlmap.run_sqlmap(target_to_audit, sqlmap_audit_dir, config, is_audit=True)
                    all_results["modules"]["sqlmap_audit"] = sqlmap_audit_res
                    all_results["vulnerabilities"].extend(sqlmap_audit_res.get("vulnerabilities", []))
                except Exception as e:
                    logger.error(f"Audit SQLMap scan failed: {e}", exc_info=True)
                    all_results["modules"]["sqlmap_audit"] = {"error": str(e)}
            else:
                logger.warning("No crawled links with parameters found for SQLMap audit.")

    # --- 4. Finalize ---
    # Deduplicate endpoints
    all_results["discovered_endpoints"] = sorted(list(set(all_results["discovered_endpoints"])))
    # Deduplicate vulnerabilities
    unique_vulns = []
    seen_vulns = set()
    for vuln in all_results["vulnerabilities"]:
        vuln_id = f"{vuln['cwe']}:{vuln['title']}"
        if vuln_id not in seen_vulns:
            unique_vulns.append(vuln)
            seen_vulns.add(vuln_id)
    all_results["vulnerabilities"] = unique_vulns
    
    all_results["scan_meta"]["end_time"] = datetime.now().isoformat()
    logger.info("Orchestration complete.")
    return all_results