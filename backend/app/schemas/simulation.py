"""The ONLY shapes a proposed fix may take (from an analyst now, from the AI in Part B).
Anything outside these shapes is refused before it touches a file."""
import ipaddress
from typing import Annotated, Literal, Union

from pydantic import BaseModel, Field, field_validator


class FirewallPolicyChange(BaseModel):
    type: Literal["firewall_policy"]
    device: str = Field(max_length=100)
    operation: Literal["set_action", "set_source", "delete_policy", "move_policy"]
    policy_id: str = Field(max_length=20)
    action: Literal["accept", "deny"] | None = None
    srcaddr: list[str] | None = Field(default=None, max_length=10)
    # move_policy: exactly one of these, the id of an existing policy the block is moved next to (checked against the
    # real configuration in config_edit, which refuses a missing or invalid target with a reason)
    before: str | None = Field(default=None, max_length=20)
    after: str | None = Field(default=None, max_length=20)


class AsaAclEntrySpec(BaseModel):
    """One narrow ASA extended entry: `{permit|deny} {ip|tcp|udp|icmp} SOURCE DESTINATION [eq PORT]`. Sources and
    destinations are `any`, `host A.B.C.D`, `object NAME`, `object-group NAME` or `A.B.C.D M.M.M.M`; the names must
    exist on the device (checked in asa_acl against the real configuration)."""
    action: Literal["permit", "deny"]
    protocol: Literal["ip", "tcp", "udp", "icmp"]
    source: str = Field(max_length=120)
    destination: str = Field(max_length=120)
    port: str | None = Field(default=None, max_length=20)


class AsaAclChange(BaseModel):
    """Cisco ASA named access-list edits (this release: remove an exact entry, insert a narrow entry at a position).
    `entry_index` counts the extended/standard entries of that access-list in file order, 1-based; `entry_text` is the
    entry's text as shown to the analyst and is re-checked so a stale index is refused."""
    type: Literal["asa_acl"]
    device: str = Field(max_length=100)
    acl: str = Field(max_length=64)
    operation: Literal["delete_entry", "insert_entry", "move_entry", "set_action"]
    entry_index: int | None = Field(default=None, ge=1, le=100000)
    entry_text: str | None = Field(default=None, max_length=300)
    # insert_entry only
    position: Literal["before", "after", "end"] | None = None
    entry: AsaAclEntrySpec | None = None
    # move_entry only: the entry `entry_index` is moved to sit immediately above `target_index`
    target_index: int | None = Field(default=None, ge=1, le=100000)
    target_text: str | None = Field(default=None, max_length=300)
    # set_action only: the entry keeps every field except permit/deny
    action: Literal["permit", "deny"] | None = None


class IosAclChange(BaseModel):
    """Cisco IOS router named extended access-list (this release: remove one verified entry). Same addressing as
    AsaAclChange: `entry_index` is the entry's position in the list (file order, 1-based), `entry_text` is re-checked."""
    type: Literal["ios_acl"]
    device: str = Field(max_length=100)
    acl: str = Field(max_length=64)
    operation: Literal["delete_entry", "insert_entry", "move_entry", "set_action"]
    entry_index: int | None = Field(default=None, ge=1, le=100000)
    entry_text: str | None = Field(default=None, max_length=300)
    # insert_entry only (sources/destinations: any | host A.B.C.D | A.B.C.D WILDCARD)
    position: Literal["before", "after", "end"] | None = None
    entry: AsaAclEntrySpec | None = None
    # move_entry only (sequence numbers preserved where the move can be represented)
    target_index: int | None = Field(default=None, ge=1, le=100000)
    target_text: str | None = Field(default=None, max_length=300)
    # set_action only
    action: Literal["permit", "deny"] | None = None


class StaticRouteChange(BaseModel):
    type: Literal["static_route"]
    device: str = Field(max_length=100)
    network: str
    gateway: str
    interface: str | None = Field(default=None, max_length=100)

    @field_validator("network")
    @classmethod
    def _network(cls, v: str) -> str:
        return str(ipaddress.ip_network(v, strict=False))

    @field_validator("gateway")
    @classmethod
    def _gateway(cls, v: str) -> str:
        return str(ipaddress.ip_address(v))


class TrunkVlanChange(BaseModel):
    type: Literal["trunk_vlan"]
    device: str = Field(max_length=100)
    interface: str = Field(max_length=100)
    vlan: int = Field(ge=1, le=4094)


class NoShutdownChange(BaseModel):
    type: Literal["no_shutdown"]
    device: str = Field(max_length=100)
    interface: str = Field(max_length=100)


class AssumeServiceChange(BaseModel):
    """Not a configuration change: assumes a service is restarted. Results are PROJECTED."""
    type: Literal["assume_service"]
    asset_id: str = Field(max_length=100)
    service: str = Field(max_length=100)


class AssumeInterfaceChange(BaseModel):
    """Not a configuration change: assumes a recorded interface is restored (admin up, oper up). Results are PROJECTED;
    the dated observation is kept unchanged and the assumption is stored beside it."""
    type: Literal["assume_interface"]
    asset_id: str = Field(max_length=100)
    interface: str = Field(max_length=100)


Change = Annotated[Union[FirewallPolicyChange, AsaAclChange, IosAclChange, StaticRouteChange, TrunkVlanChange, NoShutdownChange,
                         AssumeServiceChange, AssumeInterfaceChange], Field(discriminator="type")]


class CandidateRequest(BaseModel):
    change: Change
