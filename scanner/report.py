"""
Generates JSON and HTML reports from the aggregated scan results.
Also provides a function to prepare a prompt for Gemini summarization.
"""

import json
import os
import logging
from typing import Dict, Any, List
from jinja2 import Environment, FileSystemLoader, Template

logger = logging.getLogger("kaliscanner")

# Simple HTML template embedded as a string.
# In a real app, this would be a separate .html.j2 file.
HTML_TEMPLATE_STR = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>KaliScanner Report: {{ summary.target }}</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; line-height: 1.6; background-color: #f4f7f6; color: #333; margin: 0; padding: 0; }
        .container { max-width: 1200px; margin: 20px auto; padding: 20px; background-color: #ffffff; border-radius: 8px; box-shadow: 0 4px 12px rgba(0,0,0,0.05); }
        h1, h2, h3 { color: #1a237e; border-bottom: 2px solid #e0e0e0; padding-bottom: 5px; }
        h1 { font-size: 2.5em; text-align: center; }
        h2 { font-size: 1.8em; margin-top: 30px; }
        h3 { font-size: 1.4em; }
        code { background-color: #eee; padding: 2px 5px; border-radius: 4px; font-family: "Courier New", Courier, monospace; }
        table { width: 100%; border-collapse: collapse; margin-top: 15px; }
        th, td { border: 1px solid #ddd; padding: 10px; text-align: left; }
        th { background-color: #3f51b5; color: white; }
        tr:nth-child(even) { background-color: #f9f9f9; }
        .severity { padding: 5px 10px; color: white; border-radius: 4px; font-weight: bold; text-transform: uppercase; font-size: 0.9em; }
        .severity-critical { background-color: #d32f2f; }
        .severity-high { background-color: #f57c00; }
        .severity-medium { background-color: #fbc02d; color: #333; }
        .severity-low { background-color: #388e3c; }
        .severity-info { background-color: #1976d2; }
        .meta-box { background-color: #e8eaf6; border: 1px solid #c5cae9; padding: 15px; border-radius: 8px; margin-bottom: 20px; }
        .meta-box p { margin: 5px 0; }
        .endpoint-list { list-style-type: none; padding-left: 0; }
        .endpoint-list li { background-color: #f1f1f1; margin-bottom: 5px; padding: 8px; border-radius: 4px; font-family: "Courier New", Courier, monospace; }
    </style>
</head>
<body>
    <div class="container">
        <h1>KaliScanner Report</h1>
        
        <div class="meta-box">
            <h2>Scan Summary</h2>
            <p><strong>Target:</strong> <code>{{ summary.target }}</code></p>
            <p><strong>Scan Mode:</strong> {{ summary.scan_mode }}</p>
            <p><strong>Scan Type:</strong> {{ summary.scan_type }}</p>
            <p><strong>Timestamp:</strong> {{ summary.start_time }}</p>
            <p><strong>Unsafe Scan:</strong> {{ "Yes" if summary.is_unsafe else "No" }}</p>
        </div>

        <h2><span class="severity severity-high">{{ summary.vuln_counts.high }}</span> High, <span class="severity severity-medium">{{ summary.vuln_counts.medium }}</span> Medium, <span class="severity severity-low">{{ summary.vuln_counts.low }}</span> Low Vulnerabilities</h2>

        <h2>Vulnerability Details</h2>
        <table>
            <thead>
                <tr>
                    <th>Severity</th>
                    <th>Title</th>
                    <th>CWE</th>
                    <th>Details</th>
                    <th>Source</th>
                </tr>
            </thead>
            <tbody>
                {% for vuln in summary.vulnerabilities %}
                <tr>
                    <td><span class="severity severity-{{ vuln.severity }}">{{ vuln.severity }}</span></td>
                    <td><strong>{{ vuln.title }}</strong></td>
                    <td><code>{{ vuln.cwe }}</code></td>
                    <td>{{ vuln.description }}</td>
                    <td>{{ vuln.source_tool }}</td>
                </tr>
                {% else %}
                <tr>
                    <td colspan="5" style="text-align: center;">No vulnerabilities found.</td>
                </tr>
                {% endfor %}
            </tbody>
        </table>

        <h2>Open Ports & Services</h2>
        <table>
            <thead>
                <tr>
                    <th>Port</th>
                    <th>Protocol</th>
                    <th>State</th>
                    <th>Service</th>
                    <th>Version</th>
                </tr>
            </thead>
            <tbody>
                {% for port in summary.open_ports %}
                <tr>
                    <td><strong>{{ port.port }}</strong></td>
                    <td>{{ port.protocol }}</td>
                    <td>{{ port.state }}</td>
                    <td>{{ port.service }}</td>
                    <td>{{ port.version }}</td>
                </tr>
                {% else %}
                <tr>
                    <td colspan="5" style="text-align: center;">No open ports discovered.</td>
                </tr>
                {% endfor %}
            </tbody>
        </table>

        <h2>Discovered Endpoints ({{ summary.endpoints | length }})</h2>
        <ul class="endpoint-list">
            {% for endpoint in summary.endpoints %}
            <li>{{ endpoint }}</li>
            {% endfor %}
        </ul>

    </div>
</body>
</html>
"""

def _create_summary_object(results: Dict[str, Any]) -> Dict[str, Any]:
    """
    Parses the raw results dict into a structured summary for reporting.
    """
    summary = {
        "target": results["scan_meta"]["target"],
        "scan_mode": results["scan_meta"]["scan_mode"],
        "scan_type": results["scan_meta"]["scan_type"],
        "is_unsafe": results["scan_meta"]["is_unsafe"],
        "start_time": results["scan_meta"]["start_time"],
        "open_ports": [],
        "vulnerabilities": results.get("vulnerabilities", []),
        "endpoints": sorted(list(set(results.get("discovered_endpoints", []))))
    }
    
    # Extract ports from Nmap
    if "nmap" in results["modules"]:
        summary["open_ports"] = results["modules"]["nmap"].get("open_ports", [])
        
    # Sort vulnerabilities by severity
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    summary["vulnerabilities"].sort(
        key=lambda v: severity_order.get(v.get("severity", "info").lower(), 99)
    )

    # Get vuln counts
    vuln_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for v in summary["vulnerabilities"]:
        sev = v.get("severity", "info").lower()
        if sev in vuln_counts:
            vuln_counts[sev] += 1
    summary["vuln_counts"] = vuln_counts
    
    return summary

def generate_report(results: Dict[str, Any], output_dir: str):
    """
    Generates JSON and HTML reports.

    Args:
        results: The aggregated scan results from the orchestrator.
        output_dir: Directory to save the reports.
    """
    
    # 1. Generate Full JSON Report (raw data)
    json_raw_path = os.path.join(output_dir, "full_scan_results.json")
    try:
        with open(json_raw_path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, default=str)
        logger.info(f"Full JSON report saved to {json_raw_path}")
    except Exception as e:
        logger.error(f"Failed to write full JSON report: {e}")
        
    # 2. Create Summary Object
    try:
        summary_data = _create_summary_object(results)
    except Exception as e:
        logger.error(f"Failed to create summary object: {e}", exc_info=True)
        return

    # 3. Generate Summary JSON Report
    json_summary_path = os.path.join(output_dir, "summary.json")
    try:
        with open(json_summary_path, "w", encoding="utf-8") as f:
            json.dump(summary_data, f, indent=2, default=str)
        logger.info(f"Summary JSON report saved to {json_summary_path}")
    except Exception as e:
        logger.error(f"Failed to write summary JSON report: {e}")

    # 4. Generate HTML Report
    html_path = os.path.join(output_dir, "summary.html")
    try:
        template = Template(HTML_TEMPLATE_STR)
        html_content = template.render(summary=summary_data)
        with open(html_path, "w", encoding="utf-8") as f:
            f.write(html_content)
        logger.info(f"HTML report saved to {html_path}")
    except Exception as e:
        logger.error(f"Failed to generate HTML report: {e}", exc_info=True)

def prepare_gemini_prompt(results: Dict[str, Any]) -> str:
    """
    Prepares a text prompt with a JSON payload for Gemini summarization.
    This function DOES NOT call any API.

    Args:
        results: The aggregated scan results.

    Returns:
        A string prompt to be sent to a Gemini model.
    """
    try:
        summary_data = _create_summary_object(results)
        
        # We only need a subset of the summary for the prompt
        gemini_payload = {
            "target": summary_data["target"],
            "scan_mode": summary_data["scan_mode"],
            "vulnerability_counts": summary_data["vuln_counts"],
            "top_vulnerabilities": summary_data["vulnerabilities"][:5], # Top 5
            "open_ports": summary_data["open_ports"]
        }
        
        prompt = (
            "You are an expert cybersecurity analyst. A web application reconnaissance scan has "
            "just completed. Your task is to provide a concise, executive-level summary "
            "of the findings, identify the most critical risks, and recommend immediate "
            "actionable steps.\n\n"
            "Analyze the following JSON data and provide your report in Markdown format:\n\n"
            "```json\n"
            f"{json.dumps(gemini_payload, indent=2, default=str)}\n"
            "```\n\n"
            "Your report should include:\n"
            "1.  **Executive Summary:** A one-paragraph overview of the target's security posture.\n"
            "2.  **Critical Risks:** A bulleted list of the top 2-3 most severe findings.\n"
            "3.  **Recommended Actions:** A prioritized, numbered list of the top 3-5 "
            "mitigation steps.\n"
        )
        return prompt
        
    except Exception as e:
        logger.error(f"Failed to prepare Gemini prompt: {e}")
        return f"Error: Could not generate summary. {e}"