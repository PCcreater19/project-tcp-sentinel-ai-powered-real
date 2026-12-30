"""Persist IP reputation lookup results."""

from database.database import Database
from database.models import IPReputation
from intelligence.ip_reputation import IPReputationResult


def persist_reputation_result(
    database: Database,
    result: IPReputationResult,
) -> int:
    """Store successful, skipped, and unavailable lookup results."""
    details = {
        **result.details,
        "is_public": result.is_public,
    }

    with database.session_scope() as session:
        record = IPReputation(
            ip_address=result.ip_address,
            is_private=result.is_private,
            provider=result.provider,
            lookup_status=result.lookup_status,
            reputation_score=result.reputation_score,
            verdict=result.verdict,
            checked_at=result.checked_at,
            details=details,
        )
        session.add(record)
        session.flush()
        record_id = record.id

    return record_id