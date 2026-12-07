"""PanelAdapter Protocol and adapter factory."""
from typing import Optional, Protocol
import httpx

from hostingsync.core.models import (
    AccountDetail,
    AccountSummary,
    Capabilities,
    FtpCredentials,
    ServerAuth,
)


class PanelAdapter(Protocol):
    """Interface every control panel adapter implements."""

    async def probe(self) -> Capabilities: ...

    async def list_accounts(self) -> list[AccountSummary]: ...

    async def describe_account(self, identifier: str) -> AccountDetail: ...

    async def list_plans(self) -> list[str]: ...

    async def get_server_ip(self) -> str: ...

    async def get_account_free_bytes(self, account_id: str) -> Optional[int]: ...

    async def create_account(
        self,
        username: str,
        domain: str,
        password: str,
        plan: str,
        email: str = "",
    ) -> dict: ...

    async def create_database(self, account_id: str, db_name: str) -> str: ...

    async def create_db_user(self, account_id: str, db_user: str, password: str) -> str: ...

    async def grant_db_user(
        self,
        account_id: str,
        db_name: str,
        db_user: str,
        privileges: list[str],
    ) -> None: ...

    async def create_mailbox(
        self,
        account_id: str,
        email_addr: str,
        password: str = "",
        password_hash: str = "",
        quota_mb: Optional[int] = None,
    ) -> None: ...

    async def create_forwarder(self, account_id: str, source: str, destination: str) -> None: ...

    async def create_temp_ftp(
        self, account_id: str, domain: str = "", docroot: str = ""
    ) -> FtpCredentials: ...

    async def delete_temp_ftp(
        self, account_id: str, ftp_user: str, domain: str = ""
    ) -> None: ...


def get_adapter(auth: ServerAuth,
                transport: Optional[httpx.AsyncBaseTransport] = None) -> PanelAdapter:
    """Instantiate the appropriate PanelAdapter for the configured panel_type."""
    if auth.panel_type == "cpanel":
        from hostingsync.panels.cpanel import CPanelAdapter
        return CPanelAdapter(auth, transport=transport)
    if auth.panel_type == "plesk":
        from hostingsync.panels.plesk import PleskAdapter
        return PleskAdapter(auth, transport=transport)
    raise ValueError(f"Unsupported panel type: {auth.panel_type}")
