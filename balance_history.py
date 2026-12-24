"""
Member 2 Module: Balance History & Audit Ledger (balance_history.py)

Provides an append-only, thread-safe, SHA-256 hash-chained balance history
ledger using exact Decimal arithmetic. Supports point-in-time balance queries
via binary search, multi-criteria filtering, pagination, financial analytics
(TWAB, maximum drawdown, daily closing volatility), period reconciliation,
anomaly detection, reversals, ASCII statement formatting, and CSV/JSON export.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import threading
import uuid
from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_EVEN
from enum import Enum
from math import ceil
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

QUANTIZE_PRECISION = Decimal("0.01")
GENESIS_HASH = "0" * 64
SCHEMA_VERSION = "1.0"


# ---------------------------------------------------------------------------
# Custom Exception Hierarchy
# ---------------------------------------------------------------------------


class LedgerError(Exception):
    """Base exception for all balance history ledger errors."""


class InvalidAmountError(LedgerError):
    """Raised when a monetary amount is malformed, non-finite, or invalid."""


class InsufficientFundsError(LedgerError):
    """Raised when a transaction would breach the configured overdraft policy."""


class DuplicateTransactionError(LedgerError):
    """Raised when an idempotency key has already been recorded."""


class ChronologyError(LedgerError):
    """Raised when an entry timestamp precedes the latest recorded entry."""


class ReversalError(LedgerError):
    """Raised when an entry cannot be reversed (missing, duplicate, or invalid)."""


class IntegrityError(LedgerError):
    """Raised when hash chain or running balance verification fails."""


# ---------------------------------------------------------------------------
# Domain Enumerations
# ---------------------------------------------------------------------------


class TransactionType(str, Enum):
    """Supported ledger transaction classifications."""

    OPENING = "OPENING"
    DEPOSIT = "DEPOSIT"
    WITHDRAWAL = "WITHDRAWAL"
    TRANSFER_IN = "TRANSFER_IN"
    TRANSFER_OUT = "TRANSFER_OUT"
    INTEREST = "INTEREST"
    FEE = "FEE"
    ADJUSTMENT = "ADJUSTMENT"
    REVERSAL = "REVERSAL"


class TransactionStatus(str, Enum):
    """Lifecycle status exposed when querying ledger entries."""

    POSTED = "POSTED"
    REVERSED = "REVERSED"


CREDIT_TYPES = frozenset(
    {
        TransactionType.OPENING,
        TransactionType.DEPOSIT,
        TransactionType.TRANSFER_IN,
        TransactionType.INTEREST,
    }
)

DEBIT_TYPES = frozenset(
    {
        TransactionType.WITHDRAWAL,
        TransactionType.TRANSFER_OUT,
        TransactionType.FEE,
    }
)


# ---------------------------------------------------------------------------
# Utility Helpers
# ---------------------------------------------------------------------------


def _to_decimal(value: Decimal | int | str, field_name: str = "amount") -> Decimal:
    """Convert int/str/Decimal into a quantized finite Decimal.

    Binary floats and booleans are rejected to prevent floating-point drift
    in monetary calculations.
    """
    if isinstance(value, bool):
        raise InvalidAmountError(f"{field_name} cannot be a boolean value.")
    if isinstance(value, float):
        raise InvalidAmountError(
            f"{field_name} must be Decimal, int, or str (not float) to preserve precision."
        )
    try:
        dec = value if isinstance(value, Decimal) else Decimal(str(value).strip())
    except (InvalidOperation, ValueError) as exc:
        raise InvalidAmountError(f"Invalid {field_name}: {value!r}") from exc

    if not dec.is_finite():
        raise InvalidAmountError(f"{field_name} must be finite, got {value!r}.")

    return dec.quantize(QUANTIZE_PRECISION, rounding=ROUND_HALF_EVEN)


def _ensure_utc(dt: datetime) -> datetime:
    """Normalize a datetime object to timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _sanitize_metadata(metadata: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Deep-copy and validate that metadata is strictly JSON-serializable."""
    if not metadata:
        return {}
    try:
        serialized = json.dumps(metadata, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise LedgerError(f"Metadata must be JSON-serializable: {exc}") from exc
    return json.loads(serialized)


def _normalize_tags(tags: Optional[Sequence[str]]) -> Tuple[str, ...]:
    """Deduplicate, strip, lowercase, and sort tags for deterministic hashing."""
    if not tags:
        return ()
    return tuple(sorted({tag.strip().lower() for tag in tags if tag.strip()}))


def _compute_entry_hash(
    *,
    sequence: int,
    entry_id: str,
    timestamp: datetime,
    tx_type: TransactionType,
    amount: Decimal,
    signed_amount: Decimal,
    balance_before: Decimal,
    balance_after: Decimal,
    description: str,
    reference_id: Optional[str],
    idempotency_key: Optional[str],
    reverses_entry_id: Optional[str],
    counterparty: Optional[str],
    tags: Tuple[str, ...],
    metadata: Dict[str, Any],
    previous_hash: str,
) -> str:
    """Compute a deterministic SHA-256 digest over immutable entry fields."""
    payload = {
        "sequence": sequence,
        "entry_id": entry_id,
        "timestamp": timestamp.isoformat(),
        "tx_type": tx_type.value,
        "amount": str(amount),
        "signed_amount": str(signed_amount),
        "balance_before": str(balance_before),
        "balance_after": str(balance_after),
        "description": description,
        "reference_id": reference_id,
        "idempotency_key": idempotency_key,
        "reverses_entry_id": reverses_entry_id,
        "counterparty": counterparty,
        "tags": list(tags),
        "metadata": metadata,
        "previous_hash": previous_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hashlib.sha256(canonical).hexdigest()


# ---------------------------------------------------------------------------
# Immutable Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BalanceEntry:
    """Represents a single immutable, hash-chained balance history record."""

    sequence: int
    entry_id: str
    timestamp: datetime
    tx_type: TransactionType
    amount: Decimal
    signed_amount: Decimal
    balance_before: Decimal
    balance_after: Decimal
    description: str
    reference_id: Optional[str]
    idempotency_key: Optional[str]
    reverses_entry_id: Optional[str]
    counterparty: Optional[str]
    tags: Tuple[str, ...]
    metadata: Dict[str, Any]
    previous_hash: str
    entry_hash: str

    def to_dict(self, status: TransactionStatus = TransactionStatus.POSTED) -> Dict[str, Any]:
        """Serialize entry fields into a JSON-compatible dictionary."""
        return {
            "sequence": self.sequence,
            "entry_id": self.entry_id,
            "timestamp": self.timestamp.isoformat(),
            "tx_type": self.tx_type.value,
            "status": status.value,
            "amount": str(self.amount),
            "signed_amount": str(self.signed_amount),
            "balance_before": str(self.balance_before),
            "balance_after": str(self.balance_after),
            "description": self.description,
            "reference_id": self.reference_id,
            "idempotency_key": self.idempotency_key,
            "reverses_entry_id": self.reverses_entry_id,
            "counterparty": self.counterparty,
            "tags": list(self.tags),
            "metadata": _sanitize_metadata(self.metadata),
            "previous_hash": self.previous_hash,
            "entry_hash": self.entry_hash,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "BalanceEntry":
        """Reconstruct a BalanceEntry from serialized dictionary data."""
        return cls(
            sequence=int(data["sequence"]),
            entry_id=str(data["entry_id"]),
            timestamp=_ensure_utc(datetime.fromisoformat(data["timestamp"])),
            tx_type=TransactionType(data["tx_type"]),
            amount=_to_decimal(data["amount"], "amount"),
            signed_amount=_to_decimal(data["signed_amount"], "signed_amount"),
            balance_before=_to_decimal(data["balance_before"], "balance_before"),
            balance_after=_to_decimal(data["balance_after"], "balance_after"),
            description=str(data["description"]),
            reference_id=data.get("reference_id"),
            idempotency_key=data.get("idempotency_key"),
            reverses_entry_id=data.get("reverses_entry_id"),
            counterparty=data.get("counterparty"),
            tags=_normalize_tags(data.get("tags")),
            metadata=_sanitize_metadata(data.get("metadata")),
            previous_hash=str(data["previous_hash"]),
            entry_hash=str(data["entry_hash"]),
        )


@dataclass(frozen=True)
class PaginationResult:
    """Container for paginated balance history queries."""

    items: List[BalanceEntry]
    page: int
    page_size: int
    total_items: int
    total_pages: int
    has_previous: bool
    has_next: bool


@dataclass(frozen=True)
class ReconciliationReport:
    """Reconciliation result comparing expected vs. computed closing balance."""

    period_start: datetime
    period_end: datetime
    opening_balance: Decimal
    total_credits: Decimal
    total_debits: Decimal
    computed_closing: Decimal
    expected_closing: Decimal
    variance: Decimal
    is_reconciled: bool
    entry_count: int


@dataclass(frozen=True)
class AccountAnalytics:
    """Aggregated statistical and risk metrics over a ledger period."""

    opening_balance: Decimal
    closing_balance: Decimal
    net_change: Decimal
    total_credits: Decimal
    total_debits: Decimal
    transaction_count: int
    credit_count: int
    debit_count: int
    reversal_count: int
    min_balance: Decimal
    max_balance: Decimal
    average_entry_balance: Decimal
    time_weighted_average_balance: Decimal
    max_drawdown_amount: Decimal
    max_drawdown_pct: Decimal
    daily_balance_volatility: Decimal
    largest_credit: Decimal
    largest_debit: Decimal
    monthly_breakdown: Dict[str, Dict[str, Any]]


@dataclass(frozen=True)
class AnomalyAlert:
    """Represents a flagged unusual balance movement."""

    entry_id: str
    rule: str
    severity: str
    message: str
    amount: Decimal
    timestamp: datetime


# ---------------------------------------------------------------------------
# Core Ledger Engine
# ---------------------------------------------------------------------------


class BalanceHistoryLedger:
    """Thread-safe, append-only balance history ledger with audit verification."""

    def __init__(
        self,
        account_id: str,
        owner_name: str,
        currency: str = "INR",
        allow_overdraft: bool = False,
        overdraft_limit: Decimal | int | str = "0.00",
    ) -> None:
        if not account_id.strip():
            raise LedgerError("account_id cannot be empty.")
        if not owner_name.strip():
            raise LedgerError("owner_name cannot be empty.")

        limit = _to_decimal(overdraft_limit, "overdraft_limit")
        if limit < Decimal("0.00"):
            raise InvalidAmountError("overdraft_limit cannot be negative.")

        self.account_id = account_id.strip()
        self.owner_name = owner_name.strip()
        self.currency = currency.strip().upper()
        self.allow_overdraft = allow_overdraft
        self.overdraft_limit = limit

        self._lock = threading.RLock()
        self._entries: List[BalanceEntry] = []
        self._timestamps: List[datetime] = []
        self._entry_index: Dict[str, int] = {}
        self._idempotency_keys: Dict[str, str] = {}
        # Tracks reversed entries externally so BalanceEntry hashes stay immutable.
        self._reversed_by: Dict[str, str] = {}

    # ------------------------------------------------------------------
    # Properties & Status Helpers
    # ------------------------------------------------------------------

    @property
    def current_balance(self) -> Decimal:
        """Return the latest running balance, or 0.00 if the ledger is empty."""
        with self._lock:
            if not self._entries:
                return Decimal("0.00")
            return self._entries[-1].balance_after

    @property
    def entry_count(self) -> int:
        """Return the total number of recorded ledger entries."""
        with self._lock:
            return len(self._entries)

    @property
    def chain_tip_hash(self) -> str:
        """Return the SHA-256 hash of the newest entry, or genesis hash if empty."""
        with self._lock:
            return self._entries[-1].entry_hash if self._entries else GENESIS_HASH

    def get_effective_status(self, entry_id: str) -> TransactionStatus:
        """Return POSTED or REVERSED without mutating historical entries."""
        with self._lock:
            if entry_id not in self._entry_index:
                raise LedgerError(f"Entry not found: {entry_id}")
            if entry_id in self._reversed_by:
                return TransactionStatus.REVERSED
            return TransactionStatus.POSTED

    def get_entry(self, entry_id: str) -> BalanceEntry:
        """Fetch a single entry by ID."""
        with self._lock:
            idx = self._entry_index.get(entry_id)
            if idx is None:
                raise LedgerError(f"Entry not found: {entry_id}")
            return self._entries[idx]

    # ------------------------------------------------------------------
    # Internal Validation & Append Logic
    # ------------------------------------------------------------------

    def _validate_balance_floor(self, proposed_balance: Decimal) -> None:
        """Enforce non-negative or overdraft-limit floor rules."""
        floor = -self.overdraft_limit if self.allow_overdraft else Decimal("0.00")
        if proposed_balance < floor:
            raise InsufficientFundsError(
                f"Resulting balance {self.currency} {proposed_balance} "
                f"breaches allowed floor {self.currency} {floor}."
            )

    def _resolve_timestamp(self, timestamp: Optional[datetime]) -> datetime:
        """Ensure strictly non-decreasing UTC timestamps for binary search."""
        if timestamp is None:
            now = datetime.now(timezone.utc)
            if self._timestamps and now < self._timestamps[-1]:
                return self._timestamps[-1]
            return now

        normalized = _ensure_utc(timestamp)
        if self._timestamps and normalized < self._timestamps[-1]:
            raise ChronologyError(
                f"Timestamp {normalized.isoformat()} precedes latest entry "
                f"{self._timestamps[-1].isoformat()}."
            )
        return normalized

    def _append_entry(
        self,
        *,
        tx_type: TransactionType,
        signed_amount: Decimal,
        description: str,
        timestamp: Optional[datetime],
        reference_id: Optional[str],
        idempotency_key: Optional[str],
        reverses_entry_id: Optional[str],
        counterparty: Optional[str],
        tags: Optional[Sequence[str]],
        metadata: Optional[Dict[str, Any]],
        entry_id: Optional[str] = None,
    ) -> BalanceEntry:
        """Validate invariants, compute chain hash, and append an immutable entry."""
        if idempotency_key is not None and idempotency_key in self._idempotency_keys:
            existing_id = self._idempotency_keys[idempotency_key]
            raise DuplicateTransactionError(
                f"Duplicate idempotency_key '{idempotency_key}' "
                f"(already recorded as entry {existing_id})."
            )

        resolved_time = self._resolve_timestamp(timestamp)
        balance_before = self._entries[-1].balance_after if self._entries else Decimal("0.00")
        balance_after = (balance_before + signed_amount).quantize(
            QUANTIZE_PRECISION, rounding=ROUND_HALF_EVEN
        )
        self._validate_balance_floor(balance_after)

        sequence = len(self._entries) + 1
        previous_hash = self._entries[-1].entry_hash if self._entries else GENESIS_HASH
        resolved_id = entry_id or f"TXN-{sequence:06d}-{uuid.uuid4().hex[:8].upper()}"
        amount = abs(signed_amount).quantize(QUANTIZE_PRECISION, rounding=ROUND_HALF_EVEN)
        clean_tags = _normalize_tags(tags)
        clean_meta = _sanitize_metadata(metadata)
        clean_desc = description.strip() or tx_type.value

        entry_hash = _compute_entry_hash(
            sequence=sequence,
            entry_id=resolved_id,
            timestamp=resolved_time,
            tx_type=tx_type,
            amount=amount,
            signed_amount=signed_amount,
            balance_before=balance_before,
            balance_after=balance_after,
            description=clean_desc,
            reference_id=reference_id,
            idempotency_key=idempotency_key,
            reverses_entry_id=reverses_entry_id,
            counterparty=counterparty,
            tags=clean_tags,
            metadata=clean_meta,
            previous_hash=previous_hash,
        )

        entry = BalanceEntry(
            sequence=sequence,
            entry_id=resolved_id,
            timestamp=resolved_time,
            tx_type=tx_type,
            amount=amount,
            signed_amount=signed_amount,
            balance_before=balance_before,
            balance_after=balance_after,
            description=clean_desc,
            reference_id=reference_id,
            idempotency_key=idempotency_key,
            reverses_entry_id=reverses_entry_id,
            counterparty=counterparty,
            tags=clean_tags,
            metadata=clean_meta,
            previous_hash=previous_hash,
            entry_hash=entry_hash,
        )

        self._entries.append(entry)
        self._timestamps.append(resolved_time)
        self._entry_index[resolved_id] = len(self._entries) - 1
        if idempotency_key is not None:
            self._idempotency_keys[idempotency_key] = resolved_id
        if reverses_entry_id is not None:
            self._reversed_by[reverses_entry_id] = resolved_id

        return entry

    # ------------------------------------------------------------------
    # Public Write API
    # ------------------------------------------------------------------

    def record_transaction(
        self,
        tx_type: TransactionType,
        amount: Decimal | int | str,
        description: str = "",
        *,
        timestamp: Optional[datetime] = None,
        reference_id: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        counterparty: Optional[str] = None,
        tags: Optional[Sequence[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> BalanceEntry:
        """Record a new credit, debit, opening balance, or signed adjustment."""
        if tx_type == TransactionType.REVERSAL:
            raise ReversalError("Use reverse_entry() to create reversal transactions.")

        dec_amount = _to_decimal(amount, "amount")

        with self._lock:
            if tx_type == TransactionType.OPENING:
                if self._entries:
                    raise LedgerError("OPENING balance must be the first ledger entry.")
                if dec_amount < Decimal("0.00"):
                    raise InvalidAmountError("OPENING balance cannot be negative.")
                signed_amount = dec_amount
            elif tx_type in CREDIT_TYPES:
                if dec_amount <= Decimal("0.00"):
                    raise InvalidAmountError(f"{tx_type.value} amount must be greater than zero.")
                signed_amount = dec_amount
            elif tx_type in DEBIT_TYPES:
                if dec_amount <= Decimal("0.00"):
                    raise InvalidAmountError(f"{tx_type.value} amount must be greater than zero.")
                signed_amount = -dec_amount
            elif tx_type == TransactionType.ADJUSTMENT:
                if dec_amount == Decimal("0.00"):
                    raise InvalidAmountError("ADJUSTMENT amount cannot be zero.")
                signed_amount = dec_amount
            else:
                raise LedgerError(f"Unsupported transaction type: {tx_type}")

            return self._append_entry(
                tx_type=tx_type,
                signed_amount=signed_amount,
                description=description,
                timestamp=timestamp,
                reference_id=reference_id,
                idempotency_key=idempotency_key,
                reverses_entry_id=None,
                counterparty=counterparty,
                tags=tags,
                metadata=metadata,
            )

    def reverse_entry(
        self,
        original_entry_id: str,
        reason: str = "Transaction reversal",
        *,
        timestamp: Optional[datetime] = None,
        idempotency_key: Optional[str] = None,
    ) -> BalanceEntry:
        """Append a compensating reversal entry without altering history."""
        with self._lock:
            idx = self._entry_index.get(original_entry_id)
            if idx is None:
                raise ReversalError(f"Original entry not found: {original_entry_id}")

            original = self._entries[idx]
            if original.tx_type == TransactionType.OPENING:
                raise ReversalError("OPENING balance entries cannot be reversed.")
            if original.tx_type == TransactionType.REVERSAL:
                raise ReversalError("Reversal entries cannot be reversed again.")
            if original_entry_id in self._reversed_by:
                prior_rev = self._reversed_by[original_entry_id]
                raise ReversalError(
                    f"Entry {original_entry_id} was already reversed by {prior_rev}."
                )

            offset = (-original.signed_amount).quantize(
                QUANTIZE_PRECISION, rounding=ROUND_HALF_EVEN
            )
            return self._append_entry(
                tx_type=TransactionType.REVERSAL,
                signed_amount=offset,
                description=f"REV {original_entry_id}: {reason.strip()}",
                timestamp=timestamp,
                reference_id=original.reference_id or original_entry_id,
                idempotency_key=idempotency_key,
                reverses_entry_id=original_entry_id,
                counterparty=original.counterparty,
                tags=original.tags + ("reversal",),
                metadata={"reversed_entry_hash": original.entry_hash},
            )

    # ------------------------------------------------------------------
    # Querying, Point-in-Time Lookups & Pagination
    # ------------------------------------------------------------------

    def get_balance_at(self, target_time: datetime) -> Decimal:
        """Return the exact balance at or before target_time in O(log n) time."""
        utc_target = _ensure_utc(target_time)
        with self._lock:
            idx = bisect_right(self._timestamps, utc_target) - 1
            if idx < 0:
                return Decimal("0.00")
            return self._entries[idx].balance_after

    def filter_entries(
        self,
        *,
        start: Optional[datetime] = None,
        end: Optional[datetime] = None,
        tx_types: Optional[Sequence[TransactionType]] = None,
        status: Optional[TransactionStatus] = None,
        min_amount: Optional[Decimal | int | str] = None,
        max_amount: Optional[Decimal | int | str] = None,
        keyword: Optional[str] = None,
        required_tags: Optional[Sequence[str]] = None,
    ) -> List[BalanceEntry]:
        """Return entries matching all supplied filter criteria."""
        utc_start = _ensure_utc(start) if start is not None else None
        utc_end = _ensure_utc(end) if end is not None else None
        type_set = set(tx_types) if tx_types else None
        min_dec = _to_decimal(min_amount, "min_amount") if min_amount is not None else None
        max_dec = _to_decimal(max_amount, "max_amount") if max_amount is not None else None
        kw = keyword.strip().lower() if keyword else None
        tag_set = set(_normalize_tags(required_tags)) if required_tags else None

        with self._lock:
            results: List[BalanceEntry] = []
            for entry in self._entries:
                if utc_start is not None and entry.timestamp < utc_start:
                    continue
                if utc_end is not None and entry.timestamp > utc_end:
                    continue
                if type_set is not None and entry.tx_type not in type_set:
                    continue
                if status is not None:
                    eff = (
                        TransactionStatus.REVERSED
                        if entry.entry_id in self._reversed_by
                        else TransactionStatus.POSTED
                    )
                    if eff != status:
                        continue
                if min_dec is not None and entry.amount < min_dec:
                    continue
                if max_dec is not None and entry.amount > max_dec:
                    continue
                if tag_set is not None and not tag_set.issubset(entry.tags):
                    continue
                if kw is not None:
                    haystack = " ".join(
                        [
                            entry.entry_id,
                            entry.description,
                            entry.counterparty or "",
                            entry.reference_id or "",
                        ]
                    ).lower()
                    if kw not in haystack:
                        continue
                results.append(entry)
            return results

    def get_paginated_history(
        self,
        page: int = 1,
        page_size: int = 20,
        *,
        descending: bool = True,
        filtered_entries: Optional[List[BalanceEntry]] = None,
    ) -> PaginationResult:
        """Return a paginated slice of ledger history."""
        if page < 1:
            raise LedgerError("page must be >= 1.")
        if page_size < 1:
            raise LedgerError("page_size must be >= 1.")

        with self._lock:
            source = (
                list(filtered_entries)
                if filtered_entries is not None
                else list(self._entries)
            )
        if descending:
            source.reverse()

        total_items = len(source)
        total_pages = ceil(total_items / page_size) if total_items else 0
        start_idx = (page - 1) * page_size
        end_idx = start_idx + page_size

        return PaginationResult(
            items=source[start_idx:end_idx],
            page=page,
            page_size=page_size,
            total_items=total_items,
            total_pages=total_pages,
            has_previous=page > 1 and total_pages > 0,
            has_next=page < total_pages,
        )

    def daily_closing_balances(
        self,
        start_date: Optional[date] = None,
        end_date: Optional[date] = None,
    ) -> Dict[str, Decimal]:
        """Compute end-of-day closing balance for every calendar day in range,
        carrying forward the prior closing balance on days with no activity.
        """
        with self._lock:
            if not self._entries:
                return {}
            s_date = start_date or self._entries[0].timestamp.date()
            e_date = end_date or self._entries[-1].timestamp.date()
            if s_date > e_date:
                raise LedgerError("start_date cannot be after end_date.")

            day_start_dt = datetime.combine(s_date, time.min, tzinfo=timezone.utc)
            carry_balance = self.get_balance_at(day_start_dt - timedelta(microseconds=1))

            last_by_day: Dict[date, Decimal] = {}
            for entry in self._entries:
                d = entry.timestamp.date()
                if s_date <= d <= e_date:
                    last_by_day[d] = entry.balance_after

            output: Dict[str, Decimal] = {}
            cursor = s_date
            while cursor <= e_date:
                if cursor in last_by_day:
                    carry_balance = last_by_day[cursor]
                output[cursor.isoformat()] = carry_balance
                cursor += timedelta(days=1)
            return output

    # ------------------------------------------------------------------
    # Verification, Reconciliation, Analytics & Anomaly Detection
    # ------------------------------------------------------------------

    def verify_chain_integrity(self) -> bool:
        """Verify sequence numbering, running balance arithmetic, SHA-256 links,
        and reversal consistency across the entire ledger.

        Raises IntegrityError on the first detected discrepancy.
        """
        with self._lock:
            expected_prev_hash = GENESIS_HASH
            expected_balance = Decimal("0.00")
            seen_ids: Dict[str, BalanceEntry] = {}
            seen_reversals: set[str] = set()

            for expected_seq, entry in enumerate(self._entries, start=1):
                if entry.sequence != expected_seq:
                    raise IntegrityError(
                        f"Sequence gap at {entry.entry_id}: expected {expected_seq}, "
                        f"got {entry.sequence}."
                    )
                if entry.previous_hash != expected_prev_hash:
                    raise IntegrityError(
                        f"Broken hash link at entry {entry.entry_id}: previous_hash mismatch."
                    )
                if entry.balance_before != expected_balance:
                    raise IntegrityError(
                        f"Opening balance mismatch at {entry.entry_id}: "
                        f"expected {expected_balance}, got {entry.balance_before}."
                    )

                computed_after = (expected_balance + entry.signed_amount).quantize(
                    QUANTIZE_PRECISION, rounding=ROUND_HALF_EVEN
                )
                if entry.balance_after != computed_after:
                    raise IntegrityError(
                        f"Balance arithmetic mismatch at {entry.entry_id}: "
                        f"expected {computed_after}, got {entry.balance_after}."
                    )

                recomputed_hash = _compute_entry_hash(
                    sequence=entry.sequence,
                    entry_id=entry.entry_id,
                    timestamp=entry.timestamp,
                    tx_type=entry.tx_type,
                    amount=entry.amount,
                    signed_amount=entry.signed_amount,
                    balance_before=entry.balance_before,
                    balance_after=entry.balance_after,
                    description=entry.description,
                    reference_id=entry.reference_id,
                    idempotency_key=entry.idempotency_key,
                    reverses_entry_id=entry.reverses_entry_id,
                    counterparty=entry.counterparty,
                    tags=entry.tags,
                    metadata=entry.metadata,
                    previous_hash=entry.previous_hash,
                )
                if entry.entry_hash != recomputed_hash:
                    raise IntegrityError(
                        f"Tampered entry hash detected at {entry.entry_id}."
                    )

                if entry.reverses_entry_id is not None:
                    target = seen_ids.get(entry.reverses_entry_id)
                    if target is None:
                        raise IntegrityError(
                            f"Reversal {entry.entry_id} references unknown/future entry "
                            f"{entry.reverses_entry_id}."
                        )
                    if entry.reverses_entry_id in seen_reversals:
                        raise IntegrityError(
                            f"Duplicate reversal detected for {entry.reverses_entry_id}."
                        )
                    if entry.signed_amount != -target.signed_amount:
                        raise IntegrityError(
                            f"Reversal {entry.entry_id} amount does not negate "
                            f"{entry.reverses_entry_id}."
                        )
                    seen_reversals.add(entry.reverses_entry_id)

                seen_ids[entry.entry_id] = entry
                expected_prev_hash = entry.entry_hash
                expected_balance = entry.balance_after

            return True

    def reconcile_period(
        self,
        start: datetime,
        end: datetime,
        expected_closing: Decimal | int | str,
    ) -> ReconciliationReport:
        """Compare computed closing balance against an external statement figure."""
        utc_start = _ensure_utc(start)
        utc_end = _ensure_utc(end)
        if utc_start > utc_end:
            raise LedgerError("Reconciliation start cannot be after end.")

        expected = _to_decimal(expected_closing, "expected_closing")
        with self._lock:
            opening = self.get_balance_at(utc_start - timedelta(microseconds=1))
            entries = self.filter_entries(start=utc_start, end=utc_end)

            total_credits = sum(
                (e.signed_amount for e in entries if e.signed_amount >= Decimal("0.00")),
                Decimal("0.00"),
            )
            total_debits = sum(
                (abs(e.signed_amount) for e in entries if e.signed_amount < Decimal("0.00")),
                Decimal("0.00"),
            )
            computed = (opening + total_credits - total_debits).quantize(
                QUANTIZE_PRECISION, rounding=ROUND_HALF_EVEN
            )
            variance = (expected - computed).quantize(
                QUANTIZE_PRECISION, rounding=ROUND_HALF_EVEN
            )

            return ReconciliationReport(
                period_start=utc_start,
                period_end=utc_end,
                opening_balance=opening,
                total_credits=total_credits,
                total_debits=total_debits,
                computed_closing=computed,
                expected_closing=expected,
                variance=variance,
                is_reconciled=variance == Decimal("0.00"),
                entry_count=len(entries),
            )

    def compute_analytics(
        self,
        start: Optional[datetime] = None,
        end: Optional[datetime] = None,
    ) -> AccountAnalytics:
        """Calculate flow totals, TWAB, maximum drawdown, volatility, and monthly stats."""
        with self._lock:
            if not self._entries:
                zero = Decimal("0.00")
                return AccountAnalytics(
                    opening_balance=zero,
                    closing_balance=zero,
                    net_change=zero,
                    total_credits=zero,
                    total_debits=zero,
                    transaction_count=0,
                    credit_count=0,
                    debit_count=0,
                    reversal_count=0,
                    min_balance=zero,
                    max_balance=zero,
                    average_entry_balance=zero,
                    time_weighted_average_balance=zero,
                    max_drawdown_amount=zero,
                    max_drawdown_pct=zero,
                    daily_balance_volatility=zero,
                    largest_credit=zero,
                    largest_debit=zero,
                    monthly_breakdown={},
                )

            p_start = _ensure_utc(start) if start is not None else self._entries[0].timestamp
            p_end = _ensure_utc(end) if end is not None else self._entries[-1].timestamp
            if p_start > p_end:
                raise LedgerError("Analytics start cannot be after end.")

            opening = self.get_balance_at(p_start - timedelta(microseconds=1))
            entries = self.filter_entries(start=p_start, end=p_end)

            total_credits = Decimal("0.00")
            total_debits = Decimal("0.00")
            credit_count = 0
            debit_count = 0
            reversal_count = 0
            largest_credit = Decimal("0.00")
            largest_debit = Decimal("0.00")

            peak = opening
            min_bal = opening
            max_bal = opening
            max_dd = Decimal("0.00")
            max_dd_pct = Decimal("0.00")

            monthly: Dict[str, Dict[str, Any]] = defaultdict(
                lambda: {
                    "credits": Decimal("0.00"),
                    "debits": Decimal("0.00"),
                    "net": Decimal("0.00"),
                    "count": 0,
                    "closing_balance": Decimal("0.00"),
                }
            )

            cursor_time = p_start
            cursor_balance = opening
            weighted_sum = Decimal("0")

            for entry in entries:
                dt_seconds = Decimal(str((entry.timestamp - cursor_time).total_seconds()))
                weighted_sum += cursor_balance * dt_seconds
                cursor_time = entry.timestamp
                cursor_balance = entry.balance_after

                if entry.tx_type == TransactionType.REVERSAL:
                    reversal_count += 1

                month_key = entry.timestamp.strftime("%Y-%m")
                bucket = monthly[month_key]
                bucket["count"] += 1
                bucket["closing_balance"] = entry.balance_after

                if entry.signed_amount >= Decimal("0.00"):
                    total_credits += entry.signed_amount
                    credit_count += 1
                    bucket["credits"] += entry.signed_amount
                    if entry.signed_amount > largest_credit:
                        largest_credit = entry.signed_amount
                else:
                    debit_mag = abs(entry.signed_amount)
                    total_debits += debit_mag
                    debit_count += 1
                    bucket["debits"] += debit_mag
                    if debit_mag > largest_debit:
                        largest_debit = debit_mag

                bucket["net"] = bucket["credits"] - bucket["debits"]

                if entry.balance_after < min_bal:
                    min_bal = entry.balance_after
                if entry.balance_after > max_bal:
                    max_bal = entry.balance_after

                if entry.balance_after > peak:
                    peak = entry.balance_after
                else:
                    dd = peak - entry.balance_after
                    if dd > max_dd:
                        max_dd = dd
                        max_dd_pct = (
                            (dd / peak * Decimal("100")).quantize(
                                QUANTIZE_PRECISION, rounding=ROUND_HALF_EVEN
                            )
                            if peak > Decimal("0.00")
                            else Decimal("0.00")
                        )

            tail_seconds = Decimal(str((p_end - cursor_time).total_seconds()))
            weighted_sum += cursor_balance * tail_seconds
            total_span = Decimal(str((p_end - p_start).total_seconds()))
            closing = cursor_balance
            net_change = (closing - opening).quantize(
                QUANTIZE_PRECISION, rounding=ROUND_HALF_EVEN
            )

            twab = (
                (weighted_sum / total_span).quantize(
                    QUANTIZE_PRECISION, rounding=ROUND_HALF_EVEN
                )
                if total_span > Decimal("0")
                else closing
            )

            avg_entry_bal = (
                (sum((e.balance_after for e in entries), Decimal("0.00")) / Decimal(len(entries))).quantize(
                    QUANTIZE_PRECISION, rounding=ROUND_HALF_EVEN
                )
                if entries
                else opening
            )

            daily_map = self.daily_closing_balances(p_start.date(), p_end.date())
            daily_vals = list(daily_map.values())
            if len(daily_vals) >= 2:
                daily_mean = sum(daily_vals, Decimal("0.00")) / Decimal(len(daily_vals))
                variance = sum(
                    ((v - daily_mean) ** 2 for v in daily_vals), Decimal("0")
                ) / Decimal(len(daily_vals) - 1)
                volatility = variance.sqrt().quantize(
                    QUANTIZE_PRECISION, rounding=ROUND_HALF_EVEN
                )
            else:
                volatility = Decimal("0.00")

            return AccountAnalytics(
                opening_balance=opening,
                closing_balance=closing,
                net_change=net_change,
                total_credits=total_credits,
                total_debits=total_debits,
                transaction_count=len(entries),
                credit_count=credit_count,
                debit_count=debit_count,
                reversal_count=reversal_count,
                min_balance=min_bal,
                max_balance=max_bal,
                average_entry_balance=avg_entry_bal,
                time_weighted_average_balance=twab,
                max_drawdown_amount=max_dd,
                max_drawdown_pct=max_dd_pct,
                daily_balance_volatility=volatility,
                largest_credit=largest_credit,
                largest_debit=largest_debit,
                monthly_breakdown=dict(sorted(monthly.items())),
            )

    def detect_anomalies(
        self,
        *,
        z_threshold: Decimal = Decimal("2.0"),
        min_baseline_count: int = 3,
        large_balance_drop_pct: Decimal = Decimal("50.0"),
        rapid_debit_window_seconds: int = 60,
        rapid_debit_count_threshold: int = 3,
    ) -> List[AnomalyAlert]:
        """Scan ledger entries for outliers, steep balance drops, and debit bursts."""
        alerts: List[AnomalyAlert] = []
        prior_credits: List[Decimal] = []
        prior_debits: List[Decimal] = []
        recent_debits: List[datetime] = []

        with self._lock:
            for entry in self._entries:
                if entry.tx_type in (TransactionType.OPENING, TransactionType.REVERSAL):
                    continue

                is_debit = entry.signed_amount < Decimal("0.00")
                baseline = prior_debits if is_debit else prior_credits

                # Rule 1: Statistical outlier compared strictly against prior movements.
                if len(baseline) >= min_baseline_count:
                    mean = sum(baseline, Decimal("0.00")) / Decimal(len(baseline))
                    var = sum(((x - mean) ** 2 for x in baseline), Decimal("0")) / Decimal(
                        len(baseline)
                    )
                    std = var.sqrt()
                    if std > Decimal("0"):
                        z_score = (entry.amount - mean) / std
                        if z_score >= z_threshold:
                            alerts.append(
                                AnomalyAlert(
                                    entry_id=entry.entry_id,
                                    rule="STATISTICAL_OUTLIER",
                                    severity="HIGH" if z_score >= Decimal("3.0") else "MEDIUM",
                                    message=(
                                        f"{entry.tx_type.value} of {self.currency} {entry.amount} "
                                        f"has z-score {z_score:.2f} vs. prior baseline."
                                    ),
                                    amount=entry.amount,
                                    timestamp=entry.timestamp,
                                )
                            )

                if is_debit:
                    # Rule 2: Single debit wiping out a large percentage of balance.
                    if entry.balance_before > Decimal("0.00"):
                        drop_pct = entry.amount / entry.balance_before * Decimal("100")
                        if drop_pct >= large_balance_drop_pct:
                            alerts.append(
                                AnomalyAlert(
                                    entry_id=entry.entry_id,
                                    rule="LARGE_BALANCE_DROP",
                                    severity="HIGH",
                                    message=(
                                        f"Debit reduced balance by {drop_pct:.2f}% "
                                        f"(from {self.currency} {entry.balance_before} "
                                        f"to {self.currency} {entry.balance_after})."
                                    ),
                                    amount=entry.amount,
                                    timestamp=entry.timestamp,
                                )
                            )

                    # Rule 3: Rapid consecutive debit burst in sliding time window.
                    cutoff = entry.timestamp - timedelta(seconds=rapid_debit_window_seconds)
                    recent_debits = [ts for ts in recent_debits if ts >= cutoff]
                    recent_debits.append(entry.timestamp)
                    if len(recent_debits) >= rapid_debit_count_threshold:
                        alerts.append(
                            AnomalyAlert(
                                entry_id=entry.entry_id,
                                rule="RAPID_DEBIT_BURST",
                                severity="MEDIUM",
                                message=(
                                    f"{len(recent_debits)} debits recorded within "
                                    f"{rapid_debit_window_seconds}s window."
                                ),
                                amount=entry.amount,
                                timestamp=entry.timestamp,
                            )
                        )

                    prior_debits.append(entry.amount)
                else:
                    prior_credits.append(entry.amount)

        return alerts

    # ------------------------------------------------------------------
    # Reporting & Serialization
    # ------------------------------------------------------------------

    def format_statement(
        self,
        *,
        start: Optional[datetime] = None,
        end: Optional[datetime] = None,
    ) -> str:
        """Render a fixed-width ASCII account statement suitable for terminal output."""
        with self._lock:
            entries = self.filter_entries(start=start, end=end)
            opening = (
                self.get_balance_at(_ensure_utc(start) - timedelta(microseconds=1))
                if start is not None
                else Decimal("0.00")
            )
            closing = entries[-1].balance_after if entries else opening

            sep = "=" * 106
            thin = "-" * 106
            lines = [
                sep,
                f"BALANCE HISTORY STATEMENT | ACCOUNT: {self.account_id} | OWNER: {self.owner_name}",
                f"CURRENCY: {self.currency} | ENTRIES: {len(entries)} | "
                f"OPENING: {opening:,.2f} | CLOSING: {closing:,.2f}",
                sep,
                (
                    f"{'SEQ':>4}  {'TIMESTAMP (UTC)':<19}  {'TYPE':<12}  {'STATUS':<8}  "
                    f"{'SIGNED AMT':>13}  {'BALANCE':>13}  DESCRIPTION"
                ),
                thin,
            ]

            for entry in entries:
                status = (
                    TransactionStatus.REVERSED.value
                    if entry.entry_id in self._reversed_by
                    else TransactionStatus.POSTED.value
                )
                ts_str = entry.timestamp.strftime("%Y-%m-%d %H:%M:%S")
                amt_str = f"{entry.signed_amount:+,.2f}"
                bal_str = f"{entry.balance_after:,.2f}"
                desc = entry.description[:28]
                lines.append(
                    f"{entry.sequence:>4}  {ts_str:<19}  {entry.tx_type.value:<12}  "
                    f"{status:<8}  {amt_str:>13}  {bal_str:>13}  {desc}"
                )

            lines.extend(
                [
                    thin,
                    f"CHAIN TIP (SHA-256): {self.chain_tip_hash}",
                    sep,
                ]
            )
            return "\n".join(lines)

    def to_csv(self) -> str:
        """Export the complete ledger history as a CSV string."""
        buffer = io.StringIO()
        fieldnames = [
            "sequence",
            "entry_id",
            "timestamp",
            "tx_type",
            "status",
            "amount",
            "signed_amount",
            "balance_before",
            "balance_after",
            "description",
            "counterparty",
            "reference_id",
            "reverses_entry_id",
            "tags",
            "previous_hash",
            "entry_hash",
        ]
        writer = csv.DictWriter(buffer, fieldnames=fieldnames)
        writer.writeheader()
        with self._lock:
            for entry in self._entries:
                status = (
                    TransactionStatus.REVERSED
                    if entry.entry_id in self._reversed_by
                    else TransactionStatus.POSTED
                )
                writer.writerow(
                    {
                        "sequence": entry.sequence,
                        "entry_id": entry.entry_id,
                        "timestamp": entry.timestamp.isoformat(),
                        "tx_type": entry.tx_type.value,
                        "status": status.value,
                        "amount": str(entry.amount),
                        "signed_amount": str(entry.signed_amount),
                        "balance_before": str(entry.balance_before),
                        "balance_after": str(entry.balance_after),
                        "description": entry.description,
                        "counterparty": entry.counterparty or "",
                        "reference_id": entry.reference_id or "",
                        "reverses_entry_id": entry.reverses_entry_id or "",
                        "tags": ",".join(entry.tags),
                        "previous_hash": entry.previous_hash,
                        "entry_hash": entry.entry_hash,
                    }
                )
        return buffer.getvalue()

    def to_json(self, indent: int = 2) -> str:
        """Serialize ledger metadata and full entry chain to JSON."""
        with self._lock:
            payload = {
                "schema_version": SCHEMA_VERSION,
                "account_id": self.account_id,
                "owner_name": self.owner_name,
                "currency": self.currency,
                "allow_overdraft": self.allow_overdraft,
                "overdraft_limit": str(self.overdraft_limit),
                "entries": [
                    entry.to_dict(
                        TransactionStatus.REVERSED
                        if entry.entry_id in self._reversed_by
                        else TransactionStatus.POSTED
                    )
                    for entry in self._entries
                ],
            }
        return json.dumps(payload, indent=indent)

    @classmethod
    def from_json(cls, raw_json: str) -> "BalanceHistoryLedger":
        """Deserialize a ledger from JSON and verify complete hash chain integrity."""
        data = json.loads(raw_json)
        if data.get("schema_version") != SCHEMA_VERSION:
            raise IntegrityError(
                f"Unsupported ledger schema_version: {data.get('schema_version')!r}"
            )

        ledger = cls(
            account_id=data["account_id"],
            owner_name=data["owner_name"],
            currency=data.get("currency", "INR"),
            allow_overdraft=bool(data.get("allow_overdraft", False)),
            overdraft_limit=data.get("overdraft_limit", "0.00"),
        )

        for raw_entry in data.get("entries", []):
            entry = BalanceEntry.from_dict(raw_entry)
            if ledger._timestamps and entry.timestamp < ledger._timestamps[-1]:
                raise IntegrityError(
                    f"Non-monotonic timestamp detected at {entry.entry_id}."
                )
            ledger._entries.append(entry)
            ledger._timestamps.append(entry.timestamp)
            ledger._entry_index[entry.entry_id] = len(ledger._entries) - 1
            if entry.idempotency_key is not None:
                if entry.idempotency_key in ledger._idempotency_keys:
                    raise IntegrityError(
                        f"Duplicate idempotency key in serialized data: {entry.idempotency_key}"
                    )
                ledger._idempotency_keys[entry.idempotency_key] = entry.entry_id
            if entry.reverses_entry_id is not None:
                ledger._reversed_by[entry.reverses_entry_id] = entry.entry_id

        ledger.verify_chain_integrity()
        return ledger

    def save_json(self, filepath: str | Path) -> None:
        """Write serialized ledger JSON to disk."""
        Path(filepath).write_text(self.to_json(), encoding="utf-8")

    @classmethod
    def load_json(cls, filepath: str | Path) -> "BalanceHistoryLedger":
        """Load and integrity-verify a ledger JSON file from disk."""
        return cls.from_json(Path(filepath).read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Runnable Demonstration
# ---------------------------------------------------------------------------


def _run_demo() -> None:
    """Exercise all major BalanceHistoryLedger capabilities."""
    ledger = BalanceHistoryLedger(
        account_id="ACC-2026-0002",
        owner_name="Member 2",
        currency="INR",
        allow_overdraft=False,
    )

    ledger.record_transaction(
        TransactionType.OPENING,
        "25000.00",
        "Opening account balance",
        timestamp=datetime(2026, 11, 1, 9, 0, tzinfo=timezone.utc),
        idempotency_key="open-001",
        tags=["opening"],
    )
    ledger.record_transaction(
        TransactionType.DEPOSIT,
        "15000.00",
        "Monthly stipend deposit",
        timestamp=datetime(2026, 11, 5, 10, 30, tzinfo=timezone.utc),
        counterparty="University Payroll",
        tags=["income"],
    )
    ledger.record_transaction(
        TransactionType.WITHDRAWAL,
        "3500.00",
        "ATM cash withdrawal",
        timestamp=datetime(2026, 11, 10, 14, 15, tzinfo=timezone.utc),
        tags=["cash"],
    )
    ledger.record_transaction(
        TransactionType.TRANSFER_OUT,
        "4200.00",
        "Hostel mess transfer",
        timestamp=datetime(2026, 11, 12, 11, 0, tzinfo=timezone.utc),
        counterparty="Hostel Office",
        tags=["housing"],
    )
    ledger.record_transaction(
        TransactionType.TRANSFER_IN,
        "8500.00",
        "Project reimbursement",
        timestamp=datetime(2026, 11, 18, 16, 45, tzinfo=timezone.utc),
        counterparty="Department Fund",
        tags=["reimbursement"],
    )
    ledger.record_transaction(
        TransactionType.FEE,
        "250.00",
        "SMS alert annual fee",
        timestamp=datetime(2026, 11, 25, 8, 0, tzinfo=timezone.utc),
        tags=["fee"],
    )
    ledger.record_transaction(
        TransactionType.INTEREST,
        "320.50",
        "Monthly savings interest",
        timestamp=datetime(2026, 11, 30, 23, 59, tzinfo=timezone.utc),
        tags=["interest"],
    )

    # Rapid debit burst within 40 seconds to trigger anomaly detection.
    ledger.record_transaction(
        TransactionType.WITHDRAWAL,
        "1200.00",
        "Online order #1",
        timestamp=datetime(2026, 12, 5, 12, 0, 0, tzinfo=timezone.utc),
    )
    ledger.record_transaction(
        TransactionType.WITHDRAWAL,
        "1500.00",
        "Online order #2",
        timestamp=datetime(2026, 12, 5, 12, 0, 20, tzinfo=timezone.utc),
    )
    ledger.record_transaction(
        TransactionType.WITHDRAWAL,
        "1800.00",
        "Online order #3",
        timestamp=datetime(2026, 12, 5, 12, 0, 40, tzinfo=timezone.utc),
    )

    adjustment = ledger.record_transaction(
        TransactionType.ADJUSTMENT,
        "-500.00",
        "Duplicate merchant charge",
        timestamp=datetime(2026, 12, 10, 15, 0, tzinfo=timezone.utc),
        tags=["adjustment"],
    )
    # Large withdrawal to trigger both LARGE_BALANCE_DROP and STATISTICAL_OUTLIER.
    ledger.record_transaction(
        TransactionType.WITHDRAWAL,
        "22000.00",
        "Laptop upgrade purchase",
        timestamp=datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc),
        tags=["hardware"],
    )
    ledger.reverse_entry(
        adjustment.entry_id,
        reason="Merchant charge refunded",
        timestamp=datetime(2026, 12, 12, 10, 5, tzinfo=timezone.utc),
    )
    ledger.record_transaction(
        TransactionType.DEPOSIT,
        "10000.00",
        "Scholarship credit",
        timestamp=datetime(2026, 12, 20, 18, 30, tzinfo=timezone.utc),
        tags=["income"],
    )

    print(ledger.format_statement())
    print()

    # Point-in-time query
    pit_time = datetime(2026, 11, 20, 0, 0, tzinfo=timezone.utc)
    print(f"Balance on {pit_time.date()}: {ledger.currency} {ledger.get_balance_at(pit_time):,.2f}")

    # Integrity & JSON round-trip check
    restored = BalanceHistoryLedger.from_json(ledger.to_json())
    print(f"Hash chain verified: {ledger.verify_chain_integrity()}")
    print(f"JSON round-trip verified: {restored.chain_tip_hash == ledger.chain_tip_hash}")

    # Reconciliation
    report = ledger.reconcile_period(
        datetime(2026, 11, 1, 0, 0, tzinfo=timezone.utc),
        datetime(2026, 12, 23, 23, 59, tzinfo=timezone.utc),
        expected_closing="24370.50",
    )
    print(
        f"Reconciled: {report.is_reconciled} "
        f"(computed={report.computed_closing}, variance={report.variance})"
    )

    # Analytics
    stats = ledger.compute_analytics()
    print(
        f"Credits: {stats.total_credits:,.2f} | Debits: {stats.total_debits:,.2f} | "
        f"Net: {stats.net_change:+,.2f}"
    )
    print(
        f"TWAB: {stats.time_weighted_average_balance:,.2f} | "
        f"Max Drawdown: {stats.max_drawdown_amount:,.2f} ({stats.max_drawdown_pct}%) | "
        f"Daily Volatility: {stats.daily_balance_volatility:,.2f}"
    )

    # Anomaly alerts
    alerts = ledger.detect_anomalies()
    print(f"\nAnomaly Alerts ({len(alerts)}):")
    for alert in alerts:
        print(f"  [{alert.severity}] {alert.rule} ({alert.entry_id}): {alert.message}")

    # CSV preview
    csv_lines = ledger.to_csv().strip().splitlines()
    print(f"\nCSV Export rows (including header): {len(csv_lines)}")


if __name__ == "__main__":
    _run_demo()
