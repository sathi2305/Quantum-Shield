"""
Simulated autonomous containment actions.

These functions represent what an autonomous defense system WOULD do
against real infrastructure (firewall rules, EDR isolation, SOAR
playbooks). In this prototype they are pure simulations — they only
return a structured description of the action taken and log it. No
real network device, host, or account is touched.

To integrate with real infrastructure, replace the body of each
function with calls to your firewall/EDR/SOAR APIs, guarded by proper
auth, approval workflows, and rollback procedures.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass
class ActionResult:
    action: str
    target: str
    detail: str
    timestamp: str
    simulated: bool = True


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def block_ip(ip: str) -> ActionResult:
    return ActionResult(
        action="block_ip",
        target=ip,
        detail=f"[SIMULATED] Firewall rule added to drop all traffic from {ip}.",
        timestamp=_now(),
    )


def isolate_host(ip: str) -> ActionResult:
    return ActionResult(
        action="isolate_host",
        target=ip,
        detail=f"[SIMULATED] EDR agent instructed to network-isolate host {ip} "
               f"(quarantine VLAN, all traffic except mgmt).",
        timestamp=_now(),
    )


def throttle_source(ip: str) -> ActionResult:
    return ActionResult(
        action="throttle_source",
        target=ip,
        detail=f"[SIMULATED] Rate-limit rule applied to {ip} (bandwidth capped, "
               f"connection rate limited).",
        timestamp=_now(),
    )


def alert_soc(ip: str) -> ActionResult:
    return ActionResult(
        action="alert_soc",
        target=ip,
        detail=f"[SIMULATED] Low-severity alert raised to SOC queue for review "
               f"regarding activity from {ip}.",
        timestamp=_now(),
    )


ACTION_REGISTRY = {
    "block_ip": block_ip,
    "isolate_host": isolate_host,
    "throttle_source": throttle_source,
    "alert_soc": alert_soc,
}
