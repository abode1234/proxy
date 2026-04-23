import secrets
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

DC_ADDRESSES: Dict[int, Tuple[str, int]] = {
    1: ("149.154.175.53",  443),
    2: ("149.154.167.51",  443),
    3: ("149.154.175.100", 443),
    4: ("149.154.167.91",  443),
    5: ("91.108.56.130",   443),
}


@dataclass
class ProxyConfig:
    host: str = "0.0.0.0"
    port: int = 443
    secrets: List[str] = field(default_factory=list)
    max_connections: int = 1024
    connection_timeout: float = 10.0
    stats_port: int = 8080
    enable_stats: bool = True
    dc_addresses: Dict[int, Tuple[str, int]] = field(default_factory=lambda: DC_ADDRESSES)


def generate_secret() -> str:
    return secrets.token_hex(16)


def parse_secret_bytes(secret_str: str) -> bytes:
    s = secret_str.lower().strip()
    if s.startswith("dd") or s.startswith("ee"):
        return bytes.fromhex(s[2:34])
    return bytes.fromhex(s[:32])
