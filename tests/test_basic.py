"""
Unit tests for KaliScanner.
Run with: pytest
"""

import pytest
import subprocess
from unittest.mock import patch, MagicMock, mock_open

# Make sure utils and scanner are in path for tests
import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from utils.runner import run_command
from scanner.modules import nmap

@patch('subprocess.run')
def test_run_command_success(mock_subprocess_run):
    """Tests a successful command execution."""
    mock_process = MagicMock()
    mock_process.returncode = 0
    mock_process.stdout = "Success"
    mock_process.stderr = ""
    mock_subprocess_run.return_value = mock_process
    
    rc, stdout, stderr = run_command("ls -l", timeout=10)
    
    mock_subprocess_run.assert_called_once_with(
        ['ls', '-l'],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
        shell=False
    )
    assert rc == 0
    assert stdout == "Success"
    assert stderr == ""

@patch('subprocess.run')
def test_run_command_failure(mock_subprocess_run):
    """Tests a failed command execution."""
    mock_process = MagicMock()
    mock_process.returncode = 1
    mock_process.stdout = ""
    mock_process.stderr = "File not found"
    mock_subprocess_run.return_value = mock_process
    
    rc, stdout, stderr = run_command("ls non_existent_file", timeout=10)
    
    assert rc == 1
    assert stdout == ""
    assert stderr == "File not found"

@patch('subprocess.run', side_effect=subprocess.TimeoutExpired(cmd="sleep 10", timeout=5))
def test_run_command_timeout(mock_subprocess_run):
    """Tests a command that times out."""
    rc, stdout, stderr = run_command("sleep 10", timeout=5)
    
    assert rc == -1
    assert stdout == ""
    assert "TimeoutExpired" in stderr

@patch('subprocess.run', side_effect=FileNotFoundError(2, "No such file or directory", "nmap-is-not-real"))
def test_run_command_not_found(mock_subprocess_run):
    """Tests a command that is not found."""
    rc, stdout, stderr = run_command("nmap-is-not-real -F", timeout=10)
    
    assert rc == -1
    assert stdout == ""
    assert "FileNotFoundError" in stderr
    assert "nmap-is-not-real" in stderr

@patch('kaliscanner.utils.runner.run_command')
def test_nmap_fast_scan(mock_run_command):
    """Tests the nmap module's fast scan mode."""
    
    # Mock the return value of run_command
    mock_run_command.return_value = (0, "Nmap output...", "")
    
    # Mock the reading of the .grep file
    grep_output = (
        "# Nmap 7.80 scan initiated ...\n"
        "Host: 127.0.0.1 (localhost)   Status: Up\n"
        "Host: 127.0.0.1 (localhost)   Ports: 80/open/tcp//http//nginx 1.18.0 (Ubuntu)/, 443/open/tcp//https//Apache httpd 2.4.41 ((Ubuntu))/\n"
        "# Nmap done at ..."
    )
    
    # We patch 'builtins.open' which is used by 'with open(...)'
    with patch('builtins.open', mock_open(read_data=grep_output)) as mock_file:
        results = nmap.run_nmap("127.0.0.1", "/tmp/scan_output/nmap", "fast", {})
    
    # Verify run_command was called correctly
    expected_cmd = "nmap -T4 -F -oN /tmp/scan_output/nmap/nmap_fast.nmap -oG /tmp/scan_output/nmap/nmap_fast.grep -oX /tmp/scan_output/nmap/nmap_fast.xml 127.0.0.1"
    mock_run_command.assert_called_once_with(expected_cmd, timeout=1800)
    
    # Verify the file was read
    mock_file.assert_called_once_with("/tmp/scan_output/nmap/nmap_fast.grep", "r", encoding="utf-8")
    
    # Verify the parsing
    assert len(results["open_ports"]) == 2
    assert results["open_ports"][0]["port"] == 80
    assert results["open_ports"][0]["service"] == "http"
    assert results["open_ports"][0]["version"] == "nginx 1.18.0 (Ubuntu)"
    assert results["open_ports"][1]["port"] == 443
    assert results["open_ports"][1]["service"] == "https"
    
    # Verify the info vulnerability was added
    assert len(results["vulnerabilities"]) == 1
    assert results["vulnerabilities"][0]["title"] == "Web Server Exposed"