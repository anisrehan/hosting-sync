"""PanelAdapter Protocol and adapter factory."""
from typing import Optional, Protocol
import httpx

from hostingsync.core.models import AccountDetail, AccountSummary, Capabilities, ServerAuth


class PanelAdapter(Protocol):
    """Interface every control panel adapter implements."""

    async def probe(self) -> Capabilities: ...

    async def list_accounts(self) -> list[AccountSummary]: ...

    async def describe_account(self, identifier: str) -> AccountDetail: ...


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
