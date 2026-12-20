"""Lightweight Batfish connectivity probe used by /health.

It only checks that the Batfish port accepts a TCP connection. It does not load
snapshots or run questions, so it is fast and safe to call often.
"""
import socket


def port_is_reachable(host: str, port: int, timeout_seconds: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout_seconds):
            return True
    except OSError:
        return False
