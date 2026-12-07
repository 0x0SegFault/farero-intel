# SPDX-License-Identifier: EUPL-1.2
"""Turns off the network in this Python process before any analysis.

farero-intel never contacts what it finds. This guard makes a mistake (ours or a
dependency's) fail loudly instead of sending a packet. For a stronger wall, run the tool
with no network at all: `unshare -rn python -m farero_intel ...` or a container with
`--network=none`.
"""
from __future__ import annotations

import socket


class NetworkBlocked(RuntimeError):
    pass


def _blocked(*_a, **_k):
    raise NetworkBlocked("farero-intel does not use the network")


def block() -> None:
    socket.socket.connect = _blocked  # type: ignore[method-assign]
    socket.socket.connect_ex = _blocked  # type: ignore[method-assign]
    socket.socket.sendto = _blocked  # type: ignore[method-assign]
    socket.create_connection = _blocked  # type: ignore[assignment]
    socket.getaddrinfo = _blocked  # type: ignore[assignment]
    socket.gethostbyname = _blocked  # type: ignore[assignment]
