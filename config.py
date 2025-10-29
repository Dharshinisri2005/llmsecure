from pydantic_settings import BaseSettings
from typing import List

class Settings(BaseSettings):
    # API Configuration
    API_TITLE: str = "LLM Firewall API"
    API_DESCRIPTION: str = "A comprehensive firewall for LLM APIs"
    API_VERSION: str = "1.0.0"
    
    # Security Configuration
    MAX_REQUEST_LENGTH: int = 10000
    MAX_REQUESTS_PER_MINUTE: int = 100
    BLOCKED_KEYWORDS: List[str] = [
        "password", "credit card", "social security", "confidential",
        "hack", "exploit", "virus", "malware", "ddos"
    ]
    SUSPICIOUS_PATTERNS: List[str] = [
        r"\b\d{16}\b",  # Credit card numbers
        r"\b\d{3}-\d{2}-\d{4}\b",  # SSN
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"  # Email
    ]

settings = Settings()