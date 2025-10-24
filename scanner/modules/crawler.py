"""
Basic Python Crawler (Fallback)
Uses requests and BeautifulSoup.
"""
import logging
import os
import re
from typing import Dict, Any, Set
from urllib.parse import urljoin, urlparse
from urllib.robotparser import RobotFileParser
import requests

logger = logging.getLogger("kaliscanner")

# Suppress SSL warnings for self-signed certs
from urllib3.exceptions import InsecureRequestWarning
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

# Max links to crawl for the basic crawler
MAX_LINKS = 200

def run_crawler(target: str, output_dir: str, ignore_robots: bool) -> Dict[str, Any]:
    """
    Runs a basic crawler.

    Args:
        target: The base URL to start crawling.
        output_dir: Directory to save crawler log.
        ignore_robots: If True, ignores robots.txt.

    Returns:
        A dictionary with discovered endpoints.
    """
    logger.info(f"Starting basic crawl on {target} (ignore_robots={ignore_robots})...")
    
    links_to_visit: Set[str] = {target}
    visited_links: Set[str] = set()
    
    base_netloc = urlparse(target).netloc
    
    # Setup robots.txt parser
    rfp = None
    if not ignore_robots:
        robots_url = urljoin(target, "/robots.txt")
        try:
            rfp = RobotFileParser()
            rfp.set_url(robots_url)
            rfp.read()
            logger.info(f"Successfully read robots.txt from {robots_url}")
        except Exception as e:
            logger.warning(f"Could not read or parse robots.txt: {e}")
            rfp = None # Continue without it

    headers = {
        "User-Agent": "KaliScanner/1.0 (BasicCrawler; +http://example.com/bot)"
    }
    
    session = requests.Session()
    
    while links_to_visit and len(visited_links) < MAX_LINKS:
        current_url = links_to_visit.pop()
        
        if current_url in visited_links:
            continue
            
        visited_links.add(current_url)
        
        # Check robots.txt
        if rfp and not rfp.can_fetch(headers["User-Agent"], current_url):
            logger.info(f"Skipping (disallowed by robots.txt): {current_url}")
            continue
            
        try:
            logger.debug(f"Crawling: {current_url}")
            response = session.get(
                current_url, 
                headers=headers, 
                timeout=5, 
                verify=False, # Ignore SSL errors
                allow_redirects=True
            )
            
            if "text/html" not in response.headers.get("Content-Type", ""):
                continue
                
            # Use BeautifulSoup if available, regex as fallback
            try:
                from bs4 import BeautifulSoup
                soup = BeautifulSoup(response.text, "html.parser")
                
                for a_tag in soup.find_all("a", href=True):
                    href = a_tag["href"]
                    full_url = urljoin(target, href).split("#")[0] # Join and remove fragment
                    
                    # Check scope
                    if urlparse(full_url).netloc == base_netloc and full_url not in visited_links:
                        links_to_visit.add(full_url)
                        
            except ImportError:
                # Fallback to regex if bs4 not installed
                links = re.findall(r'href=["\'](.*?)["\']', response.text)
                for link in links:
                    full_url = urljoin(target, link).split("#")[0]
                    if urlparse(full_url).netloc == base_netloc and full_url not in visited_links:
                        links_to_visit.add(full_url)
                        
        except requests.RequestException as e:
            logger.warning(f"Failed to fetch {current_url}: {e}")
        except Exception as e:
            logger.error(f"Error processing {current_url}: {e}", exc_info=True)

    logger.info(f"Basic crawl complete. Found {len(visited_links)} links.")
    
    output_file = os.path.join(output_dir, "crawler_links.txt")
    sorted_links = sorted(list(visited_links))
    try:
        with open(output_file, "w", encoding="utf-8") as f:
            for link in sorted_links:
                f.write(link + "\n")
    except Exception as e:
        logger.error(f"Failed to write crawler log: {e}")

    return {
        "endpoints": sorted_links,
        "raw_log": output_file
    }