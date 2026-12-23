import csv
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path

from deposit_withdrawal import (
    AccountNotFoundError,
    AccountStatus,
    AccountStatusError,
    AccountType,
    AuthenticationError,
    BankAccount,
    BankingError,
    BankService,
    InsufficientFundsError,
    InvalidAmountError,
    LimitExceededError,
    TransactionMode,
    TransactionStatus,
    TransactionType,
    check_pin_hash,
    format_receipt,
    hash_pin,
    to_decimal,
)


class BaseBankTestCase(unittest.TestCase):
    """Shared fixtures for deposit, withdrawal, and transfer tests."""

    def setUp(self):
        self.service = BankService(data_file=None, seed_demo=False)
        self.savings = self.service.create_account(
            "ACC1001", "Jeevan", AccountType.SAVINGS, Decimal("5000.00"), pin="1234"
        )
        self.current = self.service.create_account(
            "ACC1002", "Priya", AccountType.CURRENT, Decimal("2000.00"), pin="5678"
        )


class TestValidationAndSecurity(BaseBankTestCase):
    """Input validation, PIN hashing, lockout, and account status rules."""

    def test_to_decimal_valid_and_invalid(self):
        self.assertEqual(to_decimal("150"), Decimal("150.00"))
        self.assertEqual(to_decimal("99.95"), Decimal("99.95"))
        for bad in (0, -5, "12.345", "abc", "NaN", "Infinity", "-Infinity", True, False):
            with self.assertRaises(InvalidAmountError):
                to_decimal(bad)

    def test_pin_hashing_and_verification(self):
        stored = hash_pin("4829")
        self.assertIn("$", stored)
        self.assertNotIn("4829", stored)
        self.assertTrue(check_pin_hash("4829", stored))
        self.assertFalse(check_pin_hash("9999", stored))
        self.assertFalse(check_pin_hash("4829", "malformed-hash"))
        for bad_pin in ("123", "1234567", "12ab", ""):
            with self.assertRaises(ValueError):
                hash_pin(bad_pin)

    def test_pin_lockout_freezes_and_unfreeze_resets(self):
        with self.assertRaises(AuthenticationError):
            self.savings.withdraw("100.00", pin="0000")
        with self.assertRaises(AuthenticationError):
            self.savings.withdraw("100.00", pin="0000")
        with self.assertRaises(AccountStatusError):
            self.savings.withdraw("100.00", pin="0000")
        self.assertEqual(self.savings.status, AccountStatus.FROZEN)

        with self.assertRaises(AccountStatusError):
            self.savings.deposit("100.00")

        self.savings.unfreeze()
        self.assertEqual(self.savings.failed_pin_attempts, 0)
        txn = self.savings.withdraw("100.00", pin="1234")
        self.assertEqual(txn.balance_after, Decimal("4900.00"))

    def test_account_without_pin_and_closed_status(self):
        open_acc = BankAccount("ACC9001", "Guest", AccountType.SAVINGS, Decimal("2000.00"), pin=None)
        txn = open_acc.withdraw("200.00")
        self.assertEqual(txn.balance_after, Decimal("1800.00"))

        open_acc.freeze()
        with self.assertRaises(AccountStatusError):
            open_acc.deposit("50.00")
        open_acc.unfreeze()

        open_acc.status = AccountStatus.CLOSED
        with self.assertRaises(AccountStatusError):
            open_acc.freeze()
        with self.assertRaises(AccountStatusError):
            open_acc.unfreeze()
        with self.assertRaises(AccountStatusError):
            open_acc.deposit("50.00")
        with self.assertRaises(AccountStatusError):
            open_acc.withdraw("50.00")


class TestDepositsAndWithdrawals(BaseBankTestCase):
    """Exact currency math, balance rules, limits, and ATM fees."""

    def test_decimal_precision_on_deposits(self):
        self.savings.deposit("0.10", mode=TransactionMode.UPI, description="Micro credit 1")
        self.savings.deposit("0.20", mode=TransactionMode.NEFT, description="Micro credit 2")
        self.assertEqual(self.savings.balance, Decimal("5000.30"))

    def test_daily_deposit_limit_and_date_rollover(self):
        yesterday = datetime.now() - timedelta(days=1)
        self.savings.deposit("200000.00", timestamp=yesterday)
        self.savings.deposit("200000.00")
        with self.assertRaises(LimitExceededError):
            self.savings.deposit("1.00")

    def test_savings_minimum_balance_enforcement(self):
        with self.assertRaises(InsufficientFundsError):
            self.savings.withdraw("4500.01", pin="1234")
        txn = self.savings.withdraw("4500.00", pin="1234")
        self.assertEqual(txn.balance_after, Decimal("500.00"))

    def test_current_account_overdraft_limit(self):
        txn = self.current.withdraw("10000.00", pin="5678", mode=TransactionMode.CASH)
        self.assertEqual(txn.balance_after, Decimal("-8000.00"))
        with self.assertRaises(InsufficientFundsError):
            self.current.withdraw("20000.00", pin="5678", mode=TransactionMode.CASH)

    def test_single_and_daily_withdrawal_limits(self):
        with self.assertRaises(LimitExceededError):
            self.savings.withdraw("26000.00", pin="1234")
        self.savings.deposit("60000.00")
        self.savings.withdraw("25000.00", pin="1234", mode=TransactionMode.CASH)
        self.savings.withdraw("25000.00", pin="1234", mode=TransactionMode.CASH)
        with self.assertRaises(LimitExceededError):
            self.savings.withdraw("1000.00", pin="1234", mode=TransactionMode.CASH)

    def test_atm_fee_and_reversal_restores_free_quota(self):
        for _ in range(3):
            t = self.savings.withdraw("100.00", pin="1234", mode=TransactionMode.ATM)
            self.assertEqual(t.fee, Decimal("0.00"))
        fourth = self.savings.withdraw("100.00", pin="1234", mode=TransactionMode.ATM)
        self.assertEqual(fourth.fee, Decimal("20.00"))
        self.assertEqual(self.savings.balance, Decimal("4580.00"))

        cash_txn = self.savings.withdraw("100.00", pin="1234", mode=TransactionMode.CASH)
        self.assertEqual(cash_txn.fee, Decimal("0.00"))
        self.assertEqual(self.savings.balance, Decimal("4480.00"))

        rev = self.savings.reverse_transaction(fourth.txn_id, reason="Dispense failed")
        self.assertEqual(rev.amount, Decimal("120.00"))
        self.assertEqual(self.savings.balance, Decimal("4600.00"))
        self.assertEqual(fourth.status, TransactionStatus.REVERSED)
        self.assertEqual(self.savings.get_daily_atm_count(), 3)


class TestTransfersAndReversals(BaseBankTestCase):
    """Atomic inter-account transfers and audit-safe reversals."""

    def test_self_transfer_and_missing_account_guards(self):
        with self.assertRaises(BankingError):
            self.service.transfer("ACC1001", "ACC1001", "100.00", pin="1234")
        with self.assertRaises(AccountNotFoundError):
            self.service.transfer("ACC1001", "ACC9999", "100.00", pin="1234")

    def test_receiver_daily_deposit_limit_blocks_transfer(self):
        recv = self.service.create_account(
            "ACC1003", "Rohan", AccountType.SAVINGS, Decimal("1000.00"), pin="2468"
        )
        recv.deposit("199500.00")
        with self.assertRaises(LimitExceededError):
            self.service.transfer("ACC1001", recv.account_number, "1000.00", pin="1234")
        self.assertEqual(self.savings.balance, Decimal("5000.00"))

    def test_transfer_and_atomic_reversal_guards(self):
        recv = self.service.create_account(
            "ACC1003", "Rohan", AccountType.SAVINGS, Decimal("1000.00"), pin="2468"
        )
        dep = self.savings.deposit("100.00")
        with self.assertRaises(BankingError):
            self.service.reverse_transfer(dep.txn_id)

        out_txn, in_txn = self.service.transfer("ACC1001", "ACC1003", "1500.00", pin="1234")
        self.assertEqual(out_txn.reference_id, in_txn.reference_id)
        self.assertEqual(self.savings.balance, Decimal("3600.00"))
        self.assertEqual(recv.balance, Decimal("2500.00"))

        with self.assertRaises(BankingError):
            self.savings.reverse_transaction(out_txn.txn_id)

        recv.withdraw("1900.00", pin="2468")
        with self.assertRaises(InsufficientFundsError):
            self.service.reverse_transfer(in_txn.txn_id)
        self.assertEqual(self.savings.balance, Decimal("3600.00"))
        self.assertEqual(recv.balance, Decimal("600.00"))
        self.assertEqual(out_txn.status, TransactionStatus.COMPLETED)

        recv.deposit("1500.00")
        self.service.reverse_transfer(in_txn.txn_id)
        self.assertEqual(self.savings.balance, Decimal("5100.00"))
        self.assertEqual(recv.balance, Decimal("600.00"))
        self.assertEqual(out_txn.status, TransactionStatus.REVERSED)
        self.assertEqual(in_txn.status, TransactionStatus.REVERSED)

        with self.assertRaises(BankingError):
            self.service.reverse_transfer(out_txn.txn_id)

    def test_deposit_reversal_min_balance_and_double_reversal(self):
        dep = self.savings.deposit("500.00")
        self.savings.withdraw("4600.00", pin="1234")
        with self.assertRaises(InsufficientFundsError):
            self.savings.reverse_transaction(dep.txn_id)

        self.savings.deposit("1000.00")
        self.savings.reverse_transaction(dep.txn_id)
        with self.assertRaises(BankingError):
            self.savings.reverse_transaction(dep.txn_id)


class TestInterestAndLifecycle(BaseBankTestCase):
    """Interest computation and account creation guards."""

    def test_savings_interest_and_edge_cases(self):
        txn = self.savings.apply_interest(days=365)
        self.assertEqual(txn.amount, Decimal("200.00"))
        self.assertEqual(self.savings.balance, Decimal("5200.00"))

        with self.assertRaises(InvalidAmountError):
            self.savings.apply_interest(days=0)
        with self.assertRaises(InvalidAmountError):
            self.savings.apply_interest(days=1, annual_rate_percent=Decimal("0.01"))
        with self.assertRaises(BankingError):
            self.current.apply_interest(days=30)

    def test_duplicate_account_and_negative_opening_balance(self):
        with self.assertRaises(BankingError):
            self.service.create_account("acc1001", "Duplicate", AccountType.SAVINGS)
        with self.assertRaises(InvalidAmountError):
            BankAccount("ACC8888", "Negative", AccountType.SAVINGS, Decimal("-1.00"))


class TestStatementsAnalyticsAndReceipts(BaseBankTestCase):
    """Filtering, search, mini-statements, summary invariants, and receipts."""

    def test_filter_search_mini_statement_and_summary(self):
        d1 = self.savings.deposit("1000.00", mode=TransactionMode.UPI, description="Salary bonus")
        w1 = self.savings.withdraw("300.00", pin="1234", mode=TransactionMode.CARD, description="Groceries")
        w2 = self.savings.withdraw("200.00", pin="1234", mode=TransactionMode.CASH, description="Snacks")
        rev = self.savings.reverse_transaction(w2.txn_id, reason="Mistake")
        interest = self.savings.apply_interest(days=30)

        self.assertEqual(self.savings.filter_transactions(keyword="BONUS"), [d1])
        self.assertEqual(self.savings.filter_transactions(keyword=w1.txn_id.lower()), [w1])
        self.assertEqual(
            self.savings.filter_transactions(
                mode=TransactionMode.CARD,
                min_amount=Decimal("250.00"),
                max_amount=Decimal("350.00"),
            ),
            [w1],
        )
        self.assertEqual(
            self.savings.filter_transactions(txn_type=TransactionType.WITHDRAWAL, include_reversed=False),
            [w1],
        )
        self.assertEqual(self.savings.get_mini_statement(limit=2), [interest, rev])

        summary = self.savings.get_summary()
        self.assertEqual(
            summary["net_cash_flow"],
            summary["current_balance"] - summary["opening_balance"],
        )
        self.assertEqual(summary["reversed_count"], 1)
        self.assertEqual(summary["largest_deposit"], Decimal("1000.00"))
        self.assertEqual(summary["largest_withdrawal"], Decimal("300.00"))
        self.assertEqual(summary["transaction_count"], 5)

    def test_format_receipt_output(self):
        out_txn, _ = self.service.transfer("ACC1001", "ACC1002", "500.00", pin="1234", description="Rent")
        receipt = format_receipt(out_txn, self.savings.holder_name)
        self.assertIn("BANKING MANAGEMENT SYSTEM - RECEIPT", receipt)
        self.assertIn(out_txn.txn_id, receipt)
        self.assertIn("ACC1001", receipt)
        self.assertIn("Jeevan", receipt)
        self.assertIn(out_txn.reference_id, receipt)
        self.assertIn("Rs.", receipt)


class TestPersistenceAndExport(BaseBankTestCase):
    """JSON persistence across reloads and CSV statement export."""

    def test_json_save_reload_preserves_state_and_pin(self):
        self.savings.deposit("250.00", description="Persisted credit")
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "bank.json"
            self.service.data_file = json_path
            self.service.save()

            reloaded = BankService(data_file=json_path, seed_demo=False)
            acc = reloaded.get_account("ACC1001")
            self.assertEqual(acc.balance, Decimal("5250.00"))
            self.assertEqual(len(acc.transactions), 1)
            self.assertEqual(acc.transactions[0].txn_type, TransactionType.DEPOSIT)

            with self.assertRaises(AuthenticationError):
                acc.withdraw("100.00", pin="9999")
            txn = acc.withdraw("100.00", pin="1234")
            self.assertEqual(txn.balance_after, Decimal("5150.00"))

    def test_csv_statement_export_columns_and_rows(self):
        self.savings.deposit("250.00", description="CSV test")
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "statement.csv"
            self.savings.export_statement_csv(csv_path)
            with csv_path.open(encoding="utf-8") as handle:
                rows = list(csv.reader(handle))
            self.assertEqual(len(rows), 2)
            self.assertEqual(len(rows[0]), 11)
            self.assertEqual(rows[1][2], TransactionType.DEPOSIT.value)
            self.assertEqual(rows[1][5], "250.00")


def run_with_banner() -> None:
    """Display a clean summary banner when run directly."""
    width = 62
    print("+" + "-" * width + "+")
    print(f"|{'BANKING MANAGEMENT SYSTEM - TEST SUITE REPORT':^{width}}|")
    print("+" + "-" * width + "+")

    start = time.perf_counter()
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    elapsed = time.perf_counter() - start
    passed = result.testsRun - len(result.failures) - len(result.errors)
    status = "ALL PASSED" if result.wasSuccessful() else "CHECKS FAILED"

    print("+" + "-" * width + "+")
    print(
        f"| Total: {result.testsRun:<4} | Passed: {passed:<4} | "
        f"Failed: {len(result.failures):<3} | Errors: {len(result.errors):<3} | {elapsed:>5.3f}s |"
    )
    print(f"| Status: {status:<53}|")
    print("+" + "-" * width + "+")
    sys.exit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    run_with_banner()
