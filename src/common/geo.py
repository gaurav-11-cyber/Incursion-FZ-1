"""Small geography helpers shared by the log simulator and the detectors.

All places are real cities, but every IP address used with them comes from
reserved or private ranges (RFC 1918, RFC 6598, RFC 5737), so nothing points
at a real host.
"""
from __future__ import annotations

import ipaddress
import math

EARTH_RADIUS_KM = 6371.0

# name -> (country, lat, lon)
CITIES: dict[str, tuple[str, float, float]] = {
    # home cities (India)
    "Mumbai": ("IN", 19.08, 72.88),
    "Delhi": ("IN", 28.61, 77.21),
    "Bengaluru": ("IN", 12.97, 77.59),
    "Hyderabad": ("IN", 17.39, 78.49),
    "Chennai": ("IN", 13.08, 80.27),
    "Kolkata": ("IN", 22.57, 88.36),
    "Pune": ("IN", 18.52, 73.86),
    "Ahmedabad": ("IN", 23.02, 72.57),
    "Jaipur": ("IN", 26.91, 75.79),
    "Bhubaneswar": ("IN", 20.30, 85.82),
    "Kochi": ("IN", 9.93, 76.27),
    "Nagpur": ("IN", 21.15, 79.09),
    # places for genuine foreign business trips
    "Dubai": ("AE", 25.20, 55.27),
    "London": ("GB", 51.51, -0.13),
    "Singapore": ("SG", 1.35, 103.82),
    # places attackers sign in from in the simulation (chosen to be spread out,
    # not to say anything about any country)
    "Frankfurt": ("DE", 50.11, 8.68),
    "Amsterdam": ("NL", 52.37, 4.90),
    "Ashburn": ("US", 39.04, -77.49),
    "Sao Paulo": ("BR", -23.55, -46.63),
    "Warsaw": ("PL", 52.23, 21.01),
    "Seoul": ("KR", 37.57, 126.98),
}

HOME_CITIES = [c for c, (cc, _, _) in CITIES.items() if cc == "IN"]
TRIP_FOREIGN = ["Dubai", "London", "Singapore"]
ATTACK_FOREIGN = ["Frankfurt", "Amsterdam", "Ashburn", "Sao Paulo", "Warsaw", "Seoul"]

RESERVED_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),        # private: office / home
    ipaddress.ip_network("100.64.0.0/10"),     # shared CGNAT: mobile carrier
    ipaddress.ip_network("192.0.2.0/24"),      # TEST-NET-1: hotel / roaming wifi
    ipaddress.ip_network("198.51.100.0/24"),   # TEST-NET-2: domestic attacker
    ipaddress.ip_network("203.0.113.0/24"),    # TEST-NET-3: foreign attacker
]


def is_reserved_ip(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr in net for net in RESERVED_NETS)


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance between two points, in kilometres."""
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = p2 - p1
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * EARTH_RADIUS_KM * math.asin(math.sqrt(a))


def city_distance_km(a: str, b: str) -> float:
    _, la, lo = CITIES[a]
    _, lb, mb = CITIES[b]
    return haversine_km(la, lo, lb, mb)
