"""Canonical data models for hosting-sync."""
from typing import Any, Literal, Optional
from pydantic import BaseModel, Field, model_validator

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
    table_count: Optional[int] = None
    users: list[DatabaseUser] = Field(default_factory=list)

    @property
    def is_empty(self) -> bool:
        return self.table_count == 0 or (
            self.table_count is None and self.size_bytes == 0 and not self.users
        )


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
    hosting_username: str = ""
    email: str = ""
    plan: str = ""
    ip: str = ""
    disk_used_mb: Optional[float] = None
    suspended: Optional[bool] = False


class HostingPlan(BaseModel):
    name: str
    disk_quota_mb: Optional[float] = None
    unlimited: bool = False
    guid: str = ""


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


class FtpCredentials(BaseModel):
    host: str
    port: int = 21
    username: str
    password: str
    root_path: str = ""
    use_tls: bool = True
    temporary: bool = False
    allow_plaintext_fallback: bool = True


class MigrationPlan(BaseModel):
    source_detail: AccountDetail
    source_panel: PanelType
    target_panel: PanelType
    target_username: str
    target_domain: str
    target_plan: str = ""
    db_name_map: dict[str, str] = Field(default_factory=dict)
    db_user_map: dict[str, str] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)


class VerificationReport(BaseModel):
    files_ok: bool = False
    files_checked: int = 0
    files_mismatched: list[str] = Field(default_factory=list)
    db_ok: bool = False
    db_tables: dict[str, Any] = Field(default_factory=dict)
    mail_ok: bool = False
    mail_status: str = ""
    mail_folders: dict[str, Any] = Field(default_factory=dict)
    skipped_databases: list[str] = Field(default_factory=list)
    skipped_mailboxes: list[str] = Field(default_factory=list)
    summary: str = ""
    generated_at: str = ""

    @model_validator(mode="after")
    def mark_legacy_mail_report_unverified(self):
        if not self.mail_status:
            self.mail_ok = False
            self.mail_status = "Not verified (rerun verification)"
            if " | Mail: " in self.summary:
                self.summary = self.summary.rsplit(" | Mail: ", 1)[0] + f" | Mail: {self.mail_status}"
        return self


class DnsCutoverPlan(BaseModel):
    domain: str
    source_ip: str = ""
    target_ip: str = ""
    records_to_update: list[dict[str, Any]] = Field(default_factory=list)
    target_nameservers: list[str] = Field(default_factory=list)


class MigrationStepRecord(BaseModel):
    id: int
    job_id: int
    step_name: str
    step_order: int
    status: str = "pending"
    progress_pct: int = 0
    message: str = ""
    details: dict[str, Any] = Field(default_factory=dict)
    started_at: Optional[str] = None
    finished_at: Optional[str] = None


class MigrationJobRecord(BaseModel):
    id: int
    source_server_id: int
    target_server_id: int
    source_account: str
    target_username: str
    target_domain: str
    target_plan: str = ""
    password_policy: PasswordFallbackPolicy = "pause_and_ask"
    status: str = "planned"
    plan: Optional[MigrationPlan] = None
    credentials_map: dict[str, Any] = Field(default_factory=dict)
    generated_credentials: dict[str, Any] = Field(default_factory=dict)
    report: Optional[VerificationReport] = None
    dns_cutover: Optional[DnsCutoverPlan] = None
    created_at: str = ""
    updated_at: str = ""
