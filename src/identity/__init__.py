from typing import Optional
from src.config import settings
from src.identity.base import (
    BaseIdentityProvider,
    VerificationRequest,
    VerificationSession,
    VerificationResult,
    compute_identity_hash
)
from src.identity.sanitizer import (
    SanitizedIdentityRecord,
    sanitize_identity_payload,
    assert_zero_storage
)
from src.identity.name_matcher import name_matcher, NameMatcher
from src.identity.cashfree_provider import CashfreeProvider
from src.identity.hyperverge_provider import HyperVergeProvider

def get_identity_provider(provider_name: Optional[str] = None) -> BaseIdentityProvider:
    selected = (provider_name or settings.IDENTITY_PROVIDER_DEFAULT).lower()
    if "hyperverge" in selected:
        return HyperVergeProvider()
    return CashfreeProvider()

__all__ = [
    "BaseIdentityProvider",
    "CashfreeProvider",
    "HyperVergeProvider",
    "VerificationRequest",
    "VerificationSession",
    "VerificationResult",
    "SanitizedIdentityRecord",
    "sanitize_identity_payload",
    "assert_zero_storage",
    "name_matcher",
    "NameMatcher",
    "compute_identity_hash",
    "get_identity_provider"
]
