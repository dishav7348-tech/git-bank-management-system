"""Unit tests for BalanceHistoryLedger (balance_history.py)."""

import json
import unittest
from datetime import date, datetime, timezone
from decimal import Decimal

from balance_history import (
    BalanceHistoryLedger,
    ChronologyError,
    DuplicateTransactionError,
    InsufficientFundsError,
    IntegrityError,
    InvalidAmountError,
    ReversalError,
    TransactionStatus,
    TransactionType,
)


class TestBalanceHistoryLedger(unittest.TestCase):
    def setUp(self) -> None:
        self.ledger = BalanceHistoryLedger("ACC-100", "Member 2", currency="INR")
        self.base = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
        self.opening = self.ledger.record_transaction(
            TransactionType.OPENING,
            "1000.00",
            "Opening deposit",
            timestamp=self.base,
            idempotency_key="k-open",
        )

    def test_running_balance_and_point_in_time(self) -> None:
        t1 = datetime(2026, 12, 2, 10, 0, tzinfo=timezone.utc)
        t2 = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)
        self.ledger.record_transaction(TransactionType.DEPOSIT, "500.25", "Pay", timestamp=t1)
        self.ledger.record_transaction(TransactionType.WITHDRAWAL, "200.10", "ATM", timestamp=t2)

        self.assertEqual(self.ledger.current_balance, Decimal("1300.15"))
        self.assertEqual(
            self.ledger.get_balance_at(datetime(2026, 11, 30, 0, 0, tzinfo=timezone.utc)),
            Decimal("0.00"),
        )
        self.assertEqual(self.ledger.get_balance_at(self.base), Decimal("1000.00"))
        self.assertEqual(
            self.ledger.get_balance_at(datetime(2026, 12, 2, 23, 59, tzinfo=timezone.utc)),
            Decimal("1500.25"),
        )

    def test_rejects_float_overdraft_and_duplicates(self) -> None:
        with self.assertRaises(InvalidAmountError):
            self.ledger.record_transaction(TransactionType.DEPOSIT, 10.5)  # type: ignore[arg-type]

        with self.assertRaises(InsufficientFundsError):
            self.ledger.record_transaction(TransactionType.WITHDRAWAL, "1500.00")

        with self.assertRaises(DuplicateTransactionError):
            self.ledger.record_transaction(
                TransactionType.DEPOSIT, "50.00", idempotency_key="k-open"
            )

        with self.assertRaises(ChronologyError):
            self.ledger.record_transaction(
                TransactionType.DEPOSIT,
                "50.00",
                timestamp=datetime(2026, 11, 1, 0, 0, tzinfo=timezone.utc),
            )

    def test_reversal_preserves_chain_and_blocks_double_reversal(self) -> None:
        dep = self.ledger.record_transaction(
            TransactionType.DEPOSIT,
            "300.00",
            "Bonus",
            timestamp=datetime(2026, 12, 2, 9, 0, tzinfo=timezone.utc),
        )
        rev = self.ledger.reverse_entry(
            dep.entry_id,
            reason="Entered twice",
            timestamp=datetime(2026, 12, 2, 9, 5, tzinfo=timezone.utc),
        )

        self.assertEqual(self.ledger.current_balance, Decimal("1000.00"))
        self.assertEqual(self.ledger.get_effective_status(dep.entry_id), TransactionStatus.REVERSED)
        self.assertEqual(self.ledger.get_effective_status(rev.entry_id), TransactionStatus.POSTED)
        self.assertTrue(self.ledger.verify_chain_integrity())

        with self.assertRaises(ReversalError):
            self.ledger.reverse_entry(dep.entry_id)

        with self.assertRaises(ReversalError):
            self.ledger.reverse_entry(self.opening.entry_id)

    def test_tamper_detection_on_json_reload(self) -> None:
        raw = json.loads(self.ledger.to_json())
        raw["entries"][0]["balance_after"] = "999999.00"
        with self.assertRaises(IntegrityError):
            BalanceHistoryLedger.from_json(json.dumps(raw))

    def test_analytics_reconciliation_and_daily_closing(self) -> None:
        self.ledger.record_transaction(
            TransactionType.DEPOSIT,
            "1000.00",
            "Top-up",
            timestamp=datetime(2026, 12, 3, 9, 0, tzinfo=timezone.utc),
        )
        self.ledger.record_transaction(
            TransactionType.WITHDRAWAL,
            "500.00",
            "Purchase",
            timestamp=datetime(2026, 12, 5, 9, 0, tzinfo=timezone.utc),
        )

        stats = self.ledger.compute_analytics()
        self.assertEqual(stats.max_balance, Decimal("2000.00"))
        self.assertEqual(stats.max_drawdown_amount, Decimal("500.00"))
        self.assertEqual(stats.max_drawdown_pct, Decimal("25.00"))
        self.assertIn("2026-12", stats.monthly_breakdown)

        daily = self.ledger.daily_closing_balances
