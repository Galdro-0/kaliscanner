"""
Logging configuration for KaliScanner.
"""
import logging
import sys
from logging.handlers import RotatingFileHandler

def setup_logger(log_file: str, level: int = logging.INFO) -> logging.Logger:
    """
    Configures and returns a logger instance.

    Args:
        log_file: The path to the rotating log file.
        level: The logging level (e.g., logging.INFO).
        
    Returns:
        A configured logging.Logger instance.
    """
    logger = logging.getLogger("kaliscanner")
    logger.setLevel(level)
    
    # Prevent logs from propagating to root logger
    logger.propagate = False
    
    # Clear existing handlers
    if logger.hasHandlers():
        logger.handlers.clear()

    # Formatter
    formatter = logging.Formatter(
        "%(asctime)s - [%(levelname)s] - %(filename)s:%(lineno)d - %(message)s"
    )

    # Rotating File Handler
    try:
        file_handler = RotatingFileHandler(
            log_file, 
            maxBytes=5 * 1024 * 1024, # 5 MB
            backupCount=3
        )
        file_handler.setLevel(level)
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
    except Exception as e:
        print(f"Error setting up file logger: {e}", file=sys.stderr)

    # Console (Stream) Handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.INFO) # Console is less verbose
    console_handler.setFormatter(
         logging.Formatter("[%(levelname)s] %(message)s")
    )
    logger.addHandler(console_handler)

    return logger