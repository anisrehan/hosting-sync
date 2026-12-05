"""Canonical data models for hosting-sync."""
from typing import Literal, Optional
from pydantic import BaseModel, Field

PanelType = Literal["cpanel", "plesk"]
AuthMethod = Literal["login", "token"]
PasswordFallbackPolicy = Literal["pause_and_ask", "auto_generate"]
PrivilegeLevel = Literal["root", "admin", "reseller", "user", "unknown"]
CapabilityTier = Literal["hybrid_ssh", "api_only", "unavailable"]


class SshConfig(BaseModel):
    enabled: bool = False
    host: str = ""
    port: int = 22
    username: str = "root"
    auth_type: Literal["password", "key"] = "password"
    password: str = ""
    private_key: str = ""


class ServerAuth(BaseModel):
    panel_type: PanelType
    host: str
    port: int = 2087
    verify_ssl: bool = False
    auth_method: AuthMethod = "login"
    username: str = ""
    password: str = ""
    api_token: str = ""
    ssh: SshConfig = Field(default_factory=SshConfig)


class Capabilities(BaseModel):
    panel_reachable: bool = False
    panel_version: str = ""
    auth_resolved_as: str = ""
    privilege_level: PrivilegeLevel = "unknown"
    can_create_accounts: bool = False
    can_list_accounts: bool = False
    can_manage_databases: bool = False
    can_manage_mailboxes: bool = False
    can_manage_ftp: bool = False
    can_read_dns: bool = False
    can_fileman: bool = False
    can_plesk_cli: list[str] = Field(default_factory=list)
    ssh_reachable: bool = False
    ssh_is_root: bool = False
    ssh_tools: list[str] = Field(default_factory=list)
    tier: CapabilityTier = "unavailable"
    warnings: list[str] = Field(default_factory=list)
    error: Optional[str] = None


class DomainInfo(BaseModel):
    name: str
    role: Literal["primary", "addon", "subdomain", "alias"] = "primary"
    docroot: str = ""
    php_version: str = ""


class DatabaseUser(BaseModel):
    username: str
    privileges: list[str] = Field(default_factory=list)


class DatabaseInfo(BaseModel):
    name: str
    size_bytes: Optional[int] = None
    users: list[DatabaseUser] = Field(default_factory=list)


class MailboxInfo(BaseModel):
    email: str
    quota_mb: Optional[int] = None
    used_bytes: Optional[int] = None
    has_password_hash: bool = False


class ForwarderInfo(BaseModel):
    source: str
    destination: str


class DnsRecord(BaseModel):
    name: str
    rtype: str
    value: str
    ttl: int = 3600
    priority: Optional[int] = None


class AccountSummary(BaseModel):
    username: str
    primary_domain: str
    email: str = ""
    plan: str = ""
    ip: str = ""
    disk_used_mb: Optional[float] = None
    suspended: bool = False


class AccountDetail(BaseModel):
    summary: AccountSummary
    domains: list[DomainInfo] = Field(default_factory=list)
    databases: list[DatabaseInfo] = Field(default_factory=list)
    mailboxes: list[MailboxInfo] = Field(default_factory=list)
    forwarders: list[ForwarderInfo] = Field(default_factory=list)
    dns_records: list[DnsRecord] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class ServerRecord(BaseModel):
    id: int
    name: str
    auth: ServerAuth
    last_capabilities: Optional[Capabilities] = None
    last_probed_at: Optional[str] = None
    created_at: str = ""
    updated_at: str = ""
