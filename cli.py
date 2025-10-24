#!/usr/bin/env python3
"""
KaliScanner: Automated Web Reconnaissance Tool
Entrypoint for the command-line interface.
"""

import argparse
import os
import sys
import yaml
import logging
from datetime import datetime
from typing import Dict, Any, Optional

# Ensure the scanner package is in the Python path
# In a real setup, this would be handled by `pip install .`
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from scanner.orchestrator import run_scan
from scanner.report import generate_report, prepare_gemini_prompt
from utils.logger import setup_logger

# A hardcoded legal warning
LEGAL_WARNING = """
================================================================================
                                 !!! WARNING !!!
================================================================================
 unauthorized access to computer systems is illegal.
 This tool is intended for authorized security testing and educational purposes ONLY.
 
 By using this tool, you acknowledge that you are using it in a lawful and
 ethical manner. The creators and distributors of this tool are not responsible
 for any misuse or damage caused by this software.
 
 Running "unsafe" scans (e.g., --unsafe) can be destructive and may crash
 target systems. YOU ARE SOLELY RESPONSIBLE FOR YOUR ACTIONS.
 
 To proceed with any "unsafe" module (like sqlmap), you MUST provide
 the --confirm-legal flag to acknowledge this warning.
================================================================================
"""

def main():
    """
    Main function to parse arguments and initiate the scan.
    """
    print(LEGAL_WARNING)
    
    parser = argparse.ArgumentParser(
        description="KaliScanner: Automated Web Reconnaissance Tool.",
        formatter_class=argparse.RawTextHelpFormatter
    )
    
    # Core arguments
    parser.add_argument(
        "-t", "--target", 
        required=True, 
        help="Target URL or IP address (e.g., http://example.com)"
    )
    parser.add_argument(
        "-m", "--mode", 
        choices=["fast", "balanced", "deep"], 
        default="balanced", 
        help="Scan mode:\n"
             "  fast: Quick nmap, small dirlist, sslscan.\n"
             "  balanced: Nmap -sV, nikto, medium dirlist.\n"
             "  deep: Nmap -A, full dirlist, nikto, sqlmap (if --unsafe)."
    )
    parser.add_argument(
        "-s", "--scan-type", 
        choices=["none", "crawl", "crawl_audit"], 
        default="none", 
        help="Scan type:\n"
             "  none: Run mode modules against the base target only.\n"
             "  crawl: Discover links via ZAP/crawler.\n"
             "  crawl_audit: Feed discovered links to audit tools (nikto, sqlmap)."
    )
    
    # Safety & Config arguments
    parser.add_argument(
        "--unsafe", 
        action="store_true", 
        help="Enable destructive modules (e.g., sqlmap). Requires --confirm-legal."
    )
    parser.add_argument(
        "--confirm-legal", 
        action="store_true", 
        help="Acknowledge the legal warning and consent to run unsafe scans."
    )
    parser.add_argument(
        "--config", 
        help="Path to a YAML configuration file."
    )
    parser.add_argument(
        "--ignore-robots", 
        action="store_true", 
        help="Ignore robots.txt during crawl (default: False)."
    )

    args = parser.parse_args()

    # --- Safety Check ---
    if args.unsafe and not args.confirm_legal:
        print("\n[ERROR] The --unsafe flag was provided without --confirm-legal.", file=sys.stderr)
        print("[ERROR] Please read the warning and re-run with --confirm-legal to proceed.", file=sys.stderr)
        sys.exit(1)
        
    if args.unsafe:
        print("\n[NOTICE] --unsafe flag detected. Intrusive modules are ENABLED.")
    
    # --- Configuration Loading ---
    config = load_config(args.config)

    # --- Output Directory & Logging ---
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    # Sanitize target for directory name
    safe_target_name = args.target.replace("http://", "").replace("https://", "").replace("/", "_").replace(":", "_")
    output_dir = os.path.join(config.get("output_base_dir", "."), f"scan_results_{safe_target_name}_{timestamp}")
    
    try:
        os.makedirs(output_dir, exist_ok=True)
    except OSError as e:
        print(f"[ERROR] Could not create output directory: {e}", file=sys.stderr)
        sys.exit(1)

    # Setup logger
    log_file = os.path.join(output_dir, "scan.log")
    logger = setup_logger(log_file)
    logger.info(f"KaliScanner starting.")
    logger.info(f"Scan results will be saved in: {output_dir}")
    logger.info(f"CLI Arguments: {vars(args)}")

    # --- Run Scan ---
    try:
        scan_start_time = datetime.now()
        logger.info(f"Scan started at {scan_start_time.isoformat()}")
        
        results = run_scan(
            target=args.target,
            mode=args.mode,
            scan_type=args.scan_type,
            output_dir=output_dir,
            config=config,
            is_unsafe=args.unsafe,
            ignore_robots=args.ignore_robots
        )
        
        scan_end_time = datetime.now()
        logger.info(f"Scan finished at {scan_end_time.isoformat()}. Duration: {scan_end_time - scan_start_time}")
        
        # --- Generate Report ---
        logger.info("Generating reports...")
        generate_report(results, output_dir)
        
        # --- Prepare Gemini Prompt (example) ---
        gemini_prompt = prepare_gemini_prompt(results)
        gemini_prompt_path = os.path.join(output_dir, "gemini_prompt.txt")
        with open(gemini_prompt_path, "w", encoding="utf-8") as f:
            f.write(gemini_prompt)
        logger.info(f"Gemini summarization prompt saved to: {gemini_prompt_path}")

        print("\n[SUCCESS] Scan complete.")
        print(f"Full report and logs are in: {output_dir}")
        print(f"HTML Summary: file://{os.path.abspath(output_dir)}/summary.html")

    except Exception as e:
        logger.critical(f"A critical error occurred: {e}", exc_info=True)
        print(f"\n[CRITICAL] An error occurred. Check logs for details: {log_file}", file=sys.stderr)
        sys.exit(1)

def load_config(config_path: Optional[str]) -> Dict[str, Any]:
    """
    Loads configuration from a YAML file.
    
    Args:
        config_path: Path to the YAML config file.
        
    Returns:
        A dictionary containing the configuration.
    """
    if config_path:
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                config = yaml.safe_load(f)
                if config:
                    return config
        except Exception as e:
            print(f"[WARNING] Could not load config file {config_path}: {e}", file=sys.stderr)
    return {}

if __name__ == "__main__":
    main()