import csv
import hashlib
import hmac
import json
import secrets
import uuid
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, Tuple


TWO_PLACES = Decimal("0.01")
MAX_PIN_ATTEMPTS = 3


class BankingError(Exception):
    """Base exception for banking operations."""


class InvalidAmountError(BankingError):
    """Raised when a monetary amount is invalid."""


class InsufficientFundsError(BankingError):
    """Raised when balance or minimum-balance rules are violated."""


class LimitExceededError(BankingError):
    """Raised when per-transaction or daily limits are exceeded."""


class AccountStatusError(BankingError):
    """Raised when an operation is blocked by account status."""


class AuthenticationError(BankingError):
    """Raised when PIN verification fails."""


class AccountNotFoundError(BankingError):
    """Raised when an account number does not exist."""


class AccountType(str, Enum):
    SAVINGS = "SAVINGS"
    CURRENT = "CURRENT"


class AccountStatus(str, Enum):
    ACTIVE = "ACTIVE"
    FROZEN = "FROZEN"
    CLOSED = "CLOSED"


class TransactionType(str, Enum):
    DEPOSIT = "DEPOSIT"
    WITHDRAWAL = "WITHDRAWAL"
    TRANSFER_OUT = "TRANSFER_OUT"
    TRANSFER_IN = "TRANSFER_IN"
    INTEREST = "INTEREST"
    REVERSAL = "REVERSAL"


class TransactionMode(str, Enum):
    CASH = "CASH"
    ATM = "ATM"
    UPI = "UPI"
    CARD = "CARD"
    NEFT = "NEFT"
    IMPS = "IMPS"
    CHEQUE = "CHEQUE"
    SYSTEM = "SYSTEM"


class TransactionStatus(str, Enum):
    COMPLETED = "COMPLETED"
    REVERSED = "REVERSED"


def to_decimal(amount) -> Decimal:
    """Validate and convert an input value into a positive 2-decimal amount."""
    if isinstance(amount, bool):
        raise InvalidAmountError("Boolean values are not valid amounts.")
    try:
        value = Decimal(str(amount))
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise InvalidAmountError("Amount must be a valid number.") from exc

    if not value.is_finite():
        raise InvalidAmountError("Amount must be a finite number.")
    if value <= Decimal("0"):
        raise InvalidAmountError("Amount must be greater than zero.")

    quantized = value.quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
    if value != quantized:
        raise InvalidAmountError("Amount cannot have more than 2 decimal places.")
    return quantized


def hash_pin(pin: str) -> str:
    """Hash a 4-to-6-digit PIN using a random salt and SHA-256."""
    if not isinstance(pin, str) or not pin.isdigit() or not (4 <= len(pin) <= 6):
        raise ValueError("PIN must be 4 to 6 digits.")
    salt = secrets.token_hex(8)
    digest = hashlib.sha256(f"{salt}:{pin}".encode("utf-8")).hexdigest()
    return f"{salt}${digest}"


def check_pin_hash(pin: str, stored_hash: str) -> bool:
    """Verify a PIN against a stored salted SHA-256 hash."""
    try:
        salt, expected_digest = stored_hash.split("$", 1)
    except ValueError:
        return False
    actual_digest = hashlib.sha256(f"{salt}:{pin}".encode("utf-8")).hexdigest()
    return hmac.compare_digest(actual_digest, expected_digest)


@dataclass
class Transaction:
    txn_id: str
    account_number: str
    txn_type: TransactionType
    amount: Decimal
    fee: Decimal
    balance_before: Decimal
    balance_after: Decimal
    mode: TransactionMode
    description: str
    timestamp: datetime = field(default_factory=lambda: datetime.now().replace(microsecond=0))
    status: TransactionStatus = TransactionStatus.COMPLETED
    reference_id: Optional[str] = None

    def to_dict(self) -> Dict:
        return {
            "txn_id": self.txn_id,
            "account_number": self.account_number,
            "txn_type": self.txn_type.value,
            "amount": str(self.amount),
            "fee": str(self.fee),
            "balance_before": str(self.balance_before),
            "balance_after": str(self.balance_after),
            "mode": self.mode.value,
            "description": self.description,
            "timestamp": self.timestamp.isoformat(),
            "status": self.status.value,
            "reference_id": self.reference_id,
        }

    @classmethod
    def from_dict(cls, data: Dict) -> "Transaction":
        return cls(
            txn_id=data["txn_id"],
            account_number=data["account_number"],
            txn_type=TransactionType(data["txn_type"]),
            amount=Decimal(data["amount"]),
            fee=Decimal(data["fee"]),
            balance_before=Decimal(data["balance_before"]),
            balance_after=Decimal(data["balance_after"]),
            mode=TransactionMode(data["mode"]),
            description=data["description"],
            timestamp=datetime.fromisoformat(data["timestamp"]),
            status=TransactionStatus(data["status"]),
            reference_id=data.get("reference_id"),
        )


def format_receipt(txn: Transaction, holder_name: str = "") -> str:
    """Format a printable plain-text transaction receipt."""
    lines = [
        "+" + "-" * 48 + "+",
        "|{:^48}|".format("BANKING MANAGEMENT SYSTEM - RECEIPT"),
        "+" + "-" * 48 + "+",
        f"| Transaction ID : {txn.txn_id:<30}|",
        f"| Date & Time    : {txn.timestamp.strftime('%Y-%m-%d %H:%M:%S'):<30}|",
        f"| Account No.    : {txn.account_number:<30}|",
    ]
    if holder_name:
        lines.append(f"| Account Holder : {holder_name[:30]:<30}|")
    lines.extend([
        f"| Type           : {txn.txn_type.value:<30}|",
        f"| Mode           : {txn.mode.value:<30}|",
        f"| Status         : {txn.status.value:<30}|",
        f"| Amount         : Rs. {txn.amount:>12,.2f}{'':<14}|",
        f"| Fee            : Rs. {txn.fee:>12,.2f}{'':<14}|",
        f"| Prev Balance   : Rs. {txn.balance_before:>12,.2f}{'':<14}|",
        f"| New Balance    : Rs. {txn.balance_after:>12,.2f}{'':<14}|",
        f"| Note           : {txn.description[:30]:<30}|",
    ])
    if txn.reference_id:
        lines.append(f"| Reference ID   : {txn.reference_id:<30}|")
    lines.append("+" + "-" * 48 + "+")
    return "\n".join(lines)


class BankAccount:
    """Represents a bank account with limits, fees, PIN security, and audit log."""

    DEFAULT_RULES = {
        AccountType.SAVINGS: {
            "min_balance": Decimal("500.00"),
            "overdraft_limit": Decimal("0.00"),
            "daily_deposit_limit": Decimal("200000.00"),
            "daily_withdrawal_limit": Decimal("50000.00"),
            "max_single_withdrawal": Decimal("25000.00"),
            "annual_interest_rate": Decimal("4.00"),
        },
        AccountType.CURRENT: {
            "min_balance": Decimal("0.00"),
            "overdraft_limit": Decimal("25000.00"),
            "daily_deposit_limit": Decimal("1000000.00"),
            "daily_withdrawal_limit": Decimal("200000.00"),
            "max_single_withdrawal": Decimal("100000.00"),
            "annual_interest_rate": Decimal("0.00"),
        },
    }

    def __init__(
        self,
        account_number: str,
        holder_name: str,
        account_type: AccountType = AccountType.SAVINGS,
        opening_balance: Decimal = Decimal("0.00"),
        pin: Optional[str] = None,
        free_atm_per_day: int = 3,
        atm_fee: Decimal = Decimal("20.00"),
    ):
        opening = Decimal(str(opening_balance)).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        if opening < Decimal("0.00"):
            raise InvalidAmountError("Opening balance cannot be negative.")

        rules = self.DEFAULT_RULES[account_type]
        self.account_number = account_number.strip().upper()
        self.holder_name = holder_name.strip()
        self.account_type = account_type
        self.opening_balance = opening
        self.balance = opening
        self.min_balance = rules["min_balance"]
        self.overdraft_limit = rules["overdraft_limit"]
        self.daily_deposit_limit = rules["daily_deposit_limit"]
        self.daily_withdrawal_limit = rules["daily_withdrawal_limit"]
        self.max_single_withdrawal = rules["max_single_withdrawal"]
        self.annual_interest_rate = rules["annual_interest_rate"]
        self.free_atm_per_day = free_atm_per_day
        self.atm_fee = Decimal(str(atm_fee)).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        self.pin_hash: Optional[str] = hash_pin(pin) if pin is not None else None
        self.failed_pin_attempts: int = 0
        self.status: AccountStatus = AccountStatus.ACTIVE
        self.transactions: List[Transaction] = []

    @property
    def min_allowed_balance(self) -> Decimal:
        if self.account_type == AccountType.CURRENT:
            return -self.overdraft_limit
        return self.min_balance

    def _ensure_active(self) -> None:
        if self.status != AccountStatus.ACTIVE:
            raise AccountStatusError(
                f"Account {self.account_number} is {self.status.value}; operation blocked."
            )

    def _generate_txn_id(self) -> str:
        return f"TXN-{uuid.uuid4().hex[:8].upper()}"

    def verify_pin(self, pin: Optional[str]) -> None:
        if self.pin_hash is None:
            return
        if pin is None or not check_pin_hash(pin, self.pin_hash):
            self.failed_pin_attempts += 1
            remaining = MAX_PIN_ATTEMPTS - self.failed_pin_attempts
            if remaining <= 0:
                self.status = AccountStatus.FROZEN
                raise AccountStatusError(
                    "Account frozen after 3 consecutive invalid PIN attempts."
                )
            raise AuthenticationError(f"Incorrect PIN. {remaining} attempt(s) remaining.")
        self.failed_pin_attempts = 0

    def freeze(self) -> None:
        if self.status == AccountStatus.CLOSED:
            raise AccountStatusError("Closed account cannot be frozen.")
        self.status = AccountStatus.FROZEN

    def unfreeze(self) -> None:
        if self.status == AccountStatus.CLOSED:
            raise AccountStatusError("Closed account cannot be unfrozen.")
        self.status = AccountStatus.ACTIVE
        self.failed_pin_attempts = 0

    def get_daily_total(
        self,
        txn_types: Tuple[TransactionType, ...],
        target_date: Optional[date] = None,
    ) -> Decimal:
        day = target_date or date.today()
        total = Decimal("0.00")
        for txn in self.transactions:
            if (
                txn.status == TransactionStatus.COMPLETED
                and txn.txn_type in txn_types
                and txn.timestamp.date() == day
            ):
                total += txn.amount
        return total

    def get_daily_atm_count(self, target_date: Optional[date] = None) -> int:
        day = target_date or date.today()
        return sum(
            1
            for txn in self.transactions
            if (
                txn.status == TransactionStatus.COMPLETED
                and txn.txn_type == TransactionType.WITHDRAWAL
                and txn.mode == TransactionMode.ATM
                and txn.timestamp.date() == day
            )
        )

    def calculate_withdrawal_fee(self, mode: TransactionMode) -> Decimal:
        if mode == TransactionMode.ATM and self.get_daily_atm_count() >= self.free_atm_per_day:
            return self.atm_fee
        return Decimal("0.00")

    def deposit(
        self,
        amount,
        mode: TransactionMode = TransactionMode.CASH,
        description: str = "Cash deposit",
        timestamp: Optional[datetime] = None,
    ) -> Transaction:
        self._ensure_active()
        amt = to_decimal(amount)
        when = (timestamp or datetime.now()).replace(microsecond=0)

        deposited_today = self.get_daily_total((TransactionType.DEPOSIT,), when.date())
        if deposited_today + amt > self.daily_deposit_limit:
            remaining = max(Decimal("0.00"), self.daily_deposit_limit - deposited_today)
            raise LimitExceededError(
                f"Daily deposit limit exceeded. Remaining today: Rs. {remaining:,.2f}."
            )

        before = self.balance
        after = before + amt
        self.balance = after

        txn = Transaction(
            txn_id=self._generate_txn_id(),
            account_number=self.account_number,
            txn_type=TransactionType.DEPOSIT,
            amount=amt,
            fee=Decimal("0.00"),
            balance_before=before,
            balance_after=after,
            mode=mode,
            description=description.strip() or "Deposit",
            timestamp=when,
        )
        self.transactions.append(txn)
        return txn

    def withdraw(
        self,
        amount,
        pin: Optional[str] = None,
        mode: TransactionMode = TransactionMode.ATM,
        description: str = "Cash withdrawal",
        timestamp: Optional[datetime] = None,
    ) -> Transaction:
        self._ensure_active()
        self.verify_pin(pin)
        amt = to_decimal(amount)
        when = (timestamp or datetime.now()).replace(microsecond=0)

        if amt > self.max_single_withdrawal:
            raise LimitExceededError(
                f"Exceeds per-transaction withdrawal limit of Rs. {self.max_single_withdrawal:,.2f}."
            )

        withdrawn_today = self.get_daily_total(
            (TransactionType.WITHDRAWAL, TransactionType.TRANSFER_OUT), when.date()
        )
        if withdrawn_today + amt > self.daily_withdrawal_limit:
            remaining = max(Decimal("0.00"), self.daily_withdrawal_limit - withdrawn_today)
            raise LimitExceededError(
                f"Daily withdrawal limit exceeded. Remaining today: Rs. {remaining:,.2f}."
            )

        fee = self.calculate_withdrawal_fee(mode)
        total_debit = amt + fee
        after = self.balance - total_debit

        if after < self.min_allowed_balance:
            if self.account_type == AccountType.SAVINGS:
                raise InsufficientFundsError(
                    f"Must maintain minimum balance of Rs. {self.min_balance:,.2f}. "
                    f"Available to withdraw: Rs. {max(Decimal('0.00'), self.balance - self.min_balance - fee):,.2f}."
                )
            raise InsufficientFundsError(
                f"Exceeds balance plus overdraft limit of Rs. {self.overdraft_limit:,.2f}."
            )

        before = self.balance
        self.balance = after

        txn = Transaction(
            txn_id=self._generate_txn_id(),
            account_number=self.account_number,
            txn_type=TransactionType.WITHDRAWAL,
            amount=amt,
            fee=fee,
            balance_before=before,
            balance_after=after,
            mode=mode,
            description=description.strip() or "Withdrawal",
            timestamp=when,
        )
        self.transactions.append(txn)
        return txn

    def find_transaction(self, txn_id: str) -> Optional[Transaction]:
        target = txn_id.strip().upper()
        for txn in self.transactions:
            if txn.txn_id.upper() == target:
                return txn
        return None

    def reverse_transaction(self, txn_id: str, reason: str = "Customer request") -> Transaction:
        """Audit-safe reversal for deposit or withdrawal transactions."""
        self._ensure_active()
        orig = self.find_transaction(txn_id)
        if orig is None:
            raise BankingError(f"Transaction {txn_id} not found.")
        if orig.status == TransactionStatus.REVERSED:
            raise BankingError(f"Transaction {orig.txn_id} has already been reversed.")
        if orig.txn_type not in (TransactionType.DEPOSIT, TransactionType.WITHDRAWAL):
            raise BankingError(
                f"Cannot directly reverse {orig.txn_type.value}. Use transfer reversal for transfers."
            )

        before = self.balance
        if orig.txn_type == TransactionType.DEPOSIT:
            after = before - orig.amount
            if after < self.min_allowed_balance:
                raise InsufficientFundsError(
                    "Cannot reverse deposit: balance would fall below permitted minimum."
                )
            reversal_amount = orig.amount
        else:
            reversal_amount = orig.amount + orig.fee
            after = before + reversal_amount

        self.balance = after
        orig.status = TransactionStatus.REVERSED

        reversal_txn = Transaction(
            txn_id=self._generate_txn_id(),
            account_number=self.account_number,
            txn_type=TransactionType.REVERSAL,
            amount=reversal_amount,
            fee=Decimal("0.00"),
            balance_before=before,
            balance_after=after,
            mode=TransactionMode.SYSTEM,
            description=f"Reversal of {orig.txn_id}: {reason}",
            reference_id=orig.txn_id,
        )
        self.transactions.append(reversal_txn)
        return reversal_txn

    def apply_interest(
        self,
        days: int = 30,
        annual_rate_percent: Optional[Decimal] = None,
    ) -> Transaction:
        """Credit simple interest for savings accounts."""
        self._ensure_active()
        if self.account_type != AccountType.SAVINGS:
            raise BankingError("Interest applies only to SAVINGS accounts.")
        if days <= 0:
            raise InvalidAmountError("Days must be greater than zero.")
        rate = (
            Decimal(str(annual_rate_percent))
            if annual_rate_percent is not None
            else self.annual_interest_rate
        )
        if rate <= Decimal("0") or self.balance <= Decimal("0"):
            raise InvalidAmountError("Positive balance and interest rate are required.")

        interest = (self.balance * (rate / Decimal("100")) * (Decimal(days) / Decimal("365"))).quantize(
            TWO_PLACES, rounding=ROUND_HALF_UP
        )
        if interest <= Decimal("0.00"):
            raise InvalidAmountError("Calculated interest is less than Rs. 0.01.")

        before = self.balance
        after = before + interest
        self.balance = after

        txn = Transaction(
            txn_id=self._generate_txn_id(),
            account_number=self.account_number,
            txn_type=TransactionType.INTEREST,
            amount=interest,
            fee=Decimal("0.00"),
            balance_before=before,
            balance_after=after,
            mode=TransactionMode.SYSTEM,
            description=f"{days}-day interest @ {rate}% p.a.",
        )
        self.transactions.append(txn)
        return txn

    def filter_transactions(
        self,
        txn_type: Optional[TransactionType] = None,
        mode: Optional[TransactionMode] = None,
        min_amount: Optional[Decimal] = None,
        max_amount: Optional[Decimal] = None,
        keyword: Optional[str] = None,
        include_reversed: bool = True,
    ) -> List[Transaction]:
        results = self.transactions
        if not include_reversed:
            results = [t for t in results if t.status == TransactionStatus.COMPLETED]
        if txn_type is not None:
            results = [t for t in results if t.txn_type == txn_type]
        if mode is not None:
            results = [t for t in results if t.mode == mode]
        if min_amount is not None:
            results = [t for t in results if t.amount >= min_amount]
        if max_amount is not None:
            results = [t for t in results if t.amount <= max_amount]
        if keyword:
            needle = keyword.strip().lower()
            results = [
                t for t in results
                if needle in t.description.lower() or needle in t.txn_id.lower()
            ]
        return results

    def get_mini_statement(self, limit: int = 5) -> List[Transaction]:
        return list(reversed(self.transactions[-limit:]))

    def get_summary(self) -> Dict[str, Decimal | int]:
        active = [
            t for t in self.transactions
            if t.status == TransactionStatus.COMPLETED and t.txn_type != TransactionType.REVERSAL
        ]
        deposits = [t.amount for t in active if t.txn_type == TransactionType.DEPOSIT]
        withdrawals = [t.amount for t in active if t.txn_type == TransactionType.WITHDRAWAL]
        transfers_in = [t.amount for t in active if t.txn_type == TransactionType.TRANSFER_IN]
        transfers_out = [t.amount for t in active if t.txn_type == TransactionType.TRANSFER_OUT]
        interest = [t.amount for t in active if t.txn_type == TransactionType.INTEREST]
        fees = [t.fee for t in active]

        total_in = sum(deposits, Decimal("0.00")) + sum(transfers_in, Decimal("0.00")) + sum(interest, Decimal("0.00"))
        total_out = sum(withdrawals, Decimal("0.00")) + sum(transfers_out, Decimal("0.00")) + sum(fees, Decimal("0.00"))
        deposited_today = self.get_daily_total((TransactionType.DEPOSIT,))
        withdrawn_today = self.get_daily_total((TransactionType.WITHDRAWAL, TransactionType.TRANSFER_OUT))

        return {
            "opening_balance": self.opening_balance,
            "current_balance": self.balance,
            "total_deposits": sum(deposits, Decimal("0.00")),
            "total_withdrawals": sum(withdrawals, Decimal("0.00")),
            "total_transfers_in": sum(transfers_in, Decimal("0.00")),
            "total_transfers_out": sum(transfers_out, Decimal("0.00")),
            "total_interest": sum(interest, Decimal("0.00")),
            "total_fees": sum(fees, Decimal("0.00")),
            "net_cash_flow": total_in - total_out,
            "largest_deposit": max(deposits, default=Decimal("0.00")),
            "largest_withdrawal": max(withdrawals, default=Decimal("0.00")),
            "transaction_count": len(self.transactions),
            "reversed_count": sum(1 for t in self.transactions if t.status == TransactionStatus.REVERSED),
            "remaining_deposit_limit": max(Decimal("0.00"), self.daily_deposit_limit - deposited_today),
            "remaining_withdrawal_limit": max(Decimal("0.00"), self.daily_withdrawal_limit - withdrawn_today),
            "atm_withdrawals_today": self.get_daily_atm_count(),
        }

    def export_statement_csv(self, file_path: str | Path) -> Path:
        path = Path(file_path)
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow([
                "Transaction ID", "Timestamp", "Type", "Mode", "Status",
                "Amount", "Fee", "Balance Before", "Balance After",
                "Reference ID", "Description",
            ])
            for txn in self.transactions:
                writer.writerow([
                    txn.txn_id,
                    txn.timestamp.isoformat(),
                    txn.txn_type.value,
                    txn.mode.value,
                    txn.status.value,
                    f"{txn.amount:.2f}",
                    f"{txn.fee:.2f}",
                    f"{txn.balance_before:.2f}",
                    f"{txn.balance_after:.2f}",
                    txn.reference_id or "",
                    txn.description,
                ])
        return path

    def to_dict(self) -> Dict:
        return {
            "account_number": self.account_number,
            "holder_name": self.holder_name,
            "account_type": self.account_type.value,
            "opening_balance": str(self.opening_balance),
            "balance": str(self.balance),
            "min_balance": str(self.min_balance),
            "overdraft_limit": str(self.overdraft_limit),
            "daily_deposit_limit": str(self.daily_deposit_limit),
            "daily_withdrawal_limit": str(self.daily_withdrawal_limit),
            "max_single_withdrawal": str(self.max_single_withdrawal),
            "annual_interest_rate": str(self.annual_interest_rate),
            "free_atm_per_day": self.free_atm_per_day,
            "atm_fee": str(self.atm_fee),
            "pin_hash": self.pin_hash,
            "failed_pin_attempts": self.failed_pin_attempts,
            "status": self.status.value,
            "transactions": [t.to_dict() for t in self.transactions],
        }

    @classmethod
    def from_dict(cls, data: Dict) -> "BankAccount":
        acc = cls(
            account_number=data["account_number"],
            holder_name=data["holder_name"],
            account_type=AccountType(data["account_type"]),
            opening_balance=Decimal(data["opening_balance"]),
            pin=None,
            free_atm_per_day=data["free_atm_per_day"],
            atm_fee=Decimal(data["atm_fee"]),
        )
        acc.balance = Decimal(data["balance"])
        acc.min_balance = Decimal(data["min_balance"])
        acc.overdraft_limit = Decimal(data["overdraft_limit"])
        acc.daily_deposit_limit = Decimal(data["daily_deposit_limit"])
        acc.daily_withdrawal_limit = Decimal(data["daily_withdrawal_limit"])
        acc.max_single_withdrawal = Decimal(data["max_single_withdrawal"])
        acc.annual_interest_rate = Decimal(data["annual_interest_rate"])
        acc.pin_hash = data.get("pin_hash")
        acc.failed_pin_attempts = data.get("failed_pin_attempts", 0)
        acc.status = AccountStatus(data["status"])
        acc.transactions = [Transaction.from_dict(t) for t in data.get("transactions", [])]
        return acc


class BankService:
    """Manages multiple accounts, atomic transfers, and JSON storage."""

    def __init__(self, data_file: Optional[str | Path] = None, seed_demo: bool = True):
        self.data_file = Path(data_file) if data_file else None
        self.accounts: Dict[str, BankAccount] = {}
        if self.data_file and self.data_file.exists():
            self.load()
        elif seed_demo:
            self.create_account("ACC1001", "Jeevan", AccountType.SAVINGS, Decimal("10000.00"), pin="1234")
            self.create_account("ACC1002", "Priya Nair", AccountType.CURRENT, Decimal("25000.00"), pin="5678")
            self.save()

    def create_account(
        self,
        account_number: str,
        holder_name: str,
        account_type: AccountType = AccountType.SAVINGS,
        opening_balance: Decimal = Decimal("0.00"),
        pin: Optional[str] = None,
    ) -> BankAccount:
        key = account_number.strip().upper()
        if key in self.accounts:
            raise BankingError(f"Account {key} already exists.")
        account = BankAccount(key, holder_name, account_type, opening_balance, pin=pin)
        self.accounts[key] = account
        return account

    def get_account(self, account_number: str) -> BankAccount:
        key = account_number.strip().upper()
        if key not in self.accounts:
            raise AccountNotFoundError(f"Account {key} not found.")
        return self.accounts[key]

    def transfer(
        self,
        from_acc_no: str,
        to_acc_no: str,
        amount,
        pin: Optional[str] = None,
        mode: TransactionMode = TransactionMode.IMPS,
        description: str = "Account transfer",
    ) -> Tuple[Transaction, Transaction]:
        sender = self.get_account(from_acc_no)
        receiver = self.get_account(to_acc_no)
        if sender.account_number == receiver.account_number:
            raise BankingError("Cannot transfer to the same account.")

        sender._ensure_active()
        receiver._ensure_active()
        sender.verify_pin(pin)
        amt = to_decimal(amount)

        if amt > sender.max_single_withdrawal:
            raise LimitExceededError(
                f"Exceeds sender per-transaction limit of Rs. {sender.max_single_withdrawal:,.2f}."
            )

        out_today = sender.get_daily_total((TransactionType.WITHDRAWAL, TransactionType.TRANSFER_OUT))
        if out_today + amt > sender.daily_withdrawal_limit:
            raise LimitExceededError("Sender daily debit/transfer limit exceeded.")

        if sender.balance - amt < sender.min_allowed_balance:
            raise InsufficientFundsError("Insufficient available balance for transfer.")

        in_today = receiver.get_daily_total((TransactionType.DEPOSIT,))
        if in_today + amt > receiver.daily_deposit_limit:
            raise LimitExceededError("Receiver daily deposit limit would be exceeded.")

        ref_id = f"TRF-{uuid.uuid4().hex[:8].upper()}"
        when = datetime.now().replace(microsecond=0)

        s_before = sender.balance
        sender.balance -= amt
        out_txn = Transaction(
            txn_id=sender._generate_txn_id(),
            account_number=sender.account_number,
            txn_type=TransactionType.TRANSFER_OUT,
            amount=amt,
            fee=Decimal("0.00"),
            balance_before=s_before,
            balance_after=sender.balance,
            mode=mode,
            description=f"To {receiver.account_number}: {description}",
            timestamp=when,
            reference_id=ref_id,
        )

        r_before = receiver.balance
        receiver.balance += amt
        in_txn = Transaction(
            txn_id=receiver._generate_txn_id(),
            account_number=receiver.account_number,
            txn_type=TransactionType.TRANSFER_IN,
            amount=amt,
            fee=Decimal("0.00"),
            balance_before=r_before,
            balance_after=receiver.balance,
            mode=mode,
            description=f"From {sender.account_number}: {description}",
            timestamp=when,
            reference_id=ref_id,
        )

        sender.transactions.append(out_txn)
        receiver.transactions.append(in_txn)
        return out_txn, in_txn

    def reverse_transfer(self, txn_id: str, reason: str = "Transfer reversal") -> Tuple[Transaction, Transaction]:
        """Reverse both legs of an inter-account transfer atomically."""
        matched_txn: Optional[Transaction] = None
        for acc in self.accounts.values():
            found = acc.find_transaction(txn_id)
            if found:
                matched_txn = found
                break
        if matched_txn is None or not matched_txn.reference_id:
            raise BankingError(f"Transfer transaction {txn_id} not found.")
        if matched_txn.txn_type not in (TransactionType.TRANSFER_OUT, TransactionType.TRANSFER_IN):
            raise BankingError("Specified transaction is not an inter-account transfer.")

        ref_id = matched_txn.reference_id
        out_pair: Optional[Tuple[BankAccount, Transaction]] = None
        in_pair: Optional[Tuple[BankAccount, Transaction]] = None

        for acc in self.accounts.values():
            for t in acc.transactions:
                if t.reference_id == ref_id:
                    if t.txn_type == TransactionType.TRANSFER_OUT:
                        out_pair = (acc, t)
                    elif t.txn_type == TransactionType.TRANSFER_IN:
                        in_pair = (acc, t)

        if not out_pair or not in_pair:
            raise BankingError("Could not locate both sides of the transfer.")

        sender, out_txn = out_pair
        receiver, in_txn = in_pair
        sender._ensure_active()
        receiver._ensure_active()

        if out_txn.status == TransactionStatus.REVERSED or in_txn.status == TransactionStatus.REVERSED:
            raise BankingError("Transfer has already been reversed.")
        if receiver.balance - in_txn.amount < receiver.min_allowed_balance:
            raise InsufficientFundsError("Receiver has insufficient funds to reverse transfer.")

        when = datetime.now().replace(microsecond=0)
        s_before = sender.balance
        sender.balance += out_txn.amount
        out_txn.status = TransactionStatus.REVERSED
        s_rev = Transaction(
            txn_id=sender._generate_txn_id(),
            account_number=sender.account_number,
            txn_type=TransactionType.REVERSAL,
            amount=out_txn.amount,
            fee=Decimal("0.00"),
            balance_before=s_before,
            balance_after=sender.balance,
            mode=TransactionMode.SYSTEM,
            description=f"Transfer reversal ({ref_id}): {reason}",
            timestamp=when,
            reference_id=ref_id,
        )

        r_before = receiver.balance
        receiver.balance -= in_txn.amount
        in_txn.status = TransactionStatus.REVERSED
        r_rev = Transaction(
            txn_id=receiver._generate_txn_id(),
            account_number=receiver.account_number,
            txn_type=TransactionType.REVERSAL,
            amount=in_txn.amount,
            fee=Decimal("0.00"),
            balance_before=r_before,
            balance_after=receiver.balance,
            mode=TransactionMode.SYSTEM,
            description=f"Transfer reversal ({ref_id}): {reason}",
            timestamp=when,
            reference_id=ref_id,
        )

        sender.transactions.append(s_rev)
        receiver.transactions.append(r_rev)
        return s_rev, r_rev

    def save(self) -> None:
        if not self.data_file:
            return
        payload = {num: acc.to_dict() for num, acc in self.accounts.items()}
        self.data_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def load(self) -> None:
        if not self.data_file or not self.data_file.exists():
            return
        raw = json.loads(self.data_file.read_text(encoding="utf-8"))
        self.accounts = {num: BankAccount.from_dict(data) for num, data in raw.items()}


def _choose_mode(allowed: Tuple[TransactionMode, ...], default: TransactionMode) -> TransactionMode:
    options = ", ".join(m.value for m in allowed)
    raw = input(f"Mode ({options}) [default {default.value}]: ").strip().upper()
    if not raw:
        return default
    try:
        chosen = TransactionMode(raw)
        if chosen in allowed:
            return chosen
    except ValueError:
        pass
    print(f"Invalid mode. Using {default.value}.")
    return default


def _print_transactions(txns: List[Transaction]) -> None:
    if not txns:
        print("No matching transactions found.")
        return
    print("-" * 102)
    print(
        f"{'TXN ID':<13} | {'DATE & TIME':<19} | {'TYPE':<12} | {'MODE':<6} | "
        f"{'AMOUNT':>11} | {'FEE':>7} | {'BALANCE':>11} | STATUS"
    )
    print("-" * 102)
    for t in txns:
        print(
            f"{t.txn_id:<13} | {t.timestamp.strftime('%Y-%m-%d %H:%M:%S'):<19} | "
            f"{t.txn_type.value:<12} | {t.mode.value:<6} | "
            f"{t.amount:>11,.2f} | {t.fee:>7,.2f} | {t.balance_after:>11,.2f} | {t.status.value}"
        )
    print("-" * 102)


def main() -> None:
    service = BankService(data_file="bank_data.json", seed_demo=True)
    active = service.get_account("ACC1001")
    print("=" * 56)
    print("  BANKING MANAGEMENT SYSTEM - DEPOSIT & WITHDRAWAL")
    print("=" * 56)
    print("Demo accounts: ACC1001 (SAVINGS, PIN: 1234) | ACC1002 (CURRENT, PIN: 5678)")

    deposit_modes = (
        TransactionMode.CASH, TransactionMode.UPI, TransactionMode.NEFT,
        TransactionMode.IMPS, TransactionMode.CHEQUE,
    )
    withdraw_modes = (
        TransactionMode.ATM, TransactionMode.CASH, TransactionMode.CARD,
        TransactionMode.UPI,
    )

    while True:
        print(
            f"\nActive: {active.account_number} ({active.holder_name} | "
            f"{active.account_type.value} | {active.status.value}) | "
            f"Balance: Rs. {active.balance:,.2f}"
        )
        print("1.  Deposit Money")
        print("2.  Withdraw Money")
        print("3.  Transfer Between Accounts")
        print("4.  Balance & Remaining Limits")
        print("5.  Mini Statement (Last 5)")
        print("6.  Search / Filter Transactions")
        print("7.  Account Summary & Analytics")
        print("8.  Reverse a Transaction")
        print("9.  Apply Interest (Savings)")
        print("10. Freeze / Unfreeze Account")
        print("11. Export Statement to CSV")
        print("12. Switch / Create Account")
        print("0.  Exit")

        try:
            choice = input("Select option (0-12): ").strip()

            if choice == "1":
                amt = input("Enter deposit amount (Rs.): ").strip()
                mode = _choose_mode(deposit_modes, TransactionMode.CASH)
                note = input("Description/note: ").strip() or "Deposit"
                txn = active.deposit(amt, mode=mode, description=note)
                service.save()
                print(format_receipt(txn, active.holder_name))

            elif choice == "2":
                amt = input("Enter withdrawal amount (Rs.): ").strip()
                mode = _choose_mode(withdraw_modes, TransactionMode.ATM)
                pin = input("Enter PIN: ").strip() if active.pin_hash else None
                note = input("Description/note: ").strip() or "Withdrawal"
                txn = active.withdraw(amt, pin=pin, mode=mode, description=note)
                service.save()
                print(format_receipt(txn, active.holder_name))

            elif choice == "3":
                to_acc = input("Recipient account number: ").strip()
                amt = input("Enter transfer amount (Rs.): ").strip()
                pin = input("Enter your PIN: ").strip() if active.pin_hash else None
                note = input("Transfer note: ").strip() or "Transfer"
                out_txn, _ = service.transfer(active.account_number, to_acc, amt, pin=pin, description=note)
                service.save()
                print(format_receipt(out_txn, active.holder_name))

            elif choice == "4":
                summary = active.get_summary()
                print(f"\nCurrent Balance          : Rs. {active.balance:,.2f}")
                print(f"Minimum Allowed Balance  : Rs. {active.min_allowed_balance:,.2f}")
                print(f"Remaining Deposit Limit  : Rs. {summary['remaining_deposit_limit']:,.2f}")
                print(f"Remaining Withdraw Limit : Rs. {summary['remaining_withdrawal_limit']:,.2f}")
                print(f"ATM Withdrawals Today    : {summary['atm_withdrawals_today']} (Free: {active.free_atm_per_day})")

            elif choice == "5":
                _print_transactions(active.get_mini_statement(limit=5))

            elif choice == "6":
                t_raw = input("Filter type (DEPOSIT/WITHDRAWAL/TRANSFER_OUT/TRANSFER_IN/INTEREST/REVERSAL or blank): ").strip().upper()
                t_filter = TransactionType(t_raw) if t_raw else None
                kw = input("Keyword or TXN ID (or blank): ").strip() or None
                _print_transactions(active.filter_transactions(txn_type=t_filter, keyword=kw))

            elif choice == "7":
                s = active.get_summary()
                print("\n--- Account Summary & Analytics ---")
                for key, val in s.items():
                    label = key.replace("_", " ").title()
                    if isinstance(val, Decimal):
                        print(f"{label:<26}: Rs. {val:>12,.2f}")
                    else:
                        print(f"{label:<26}: {val}")

            elif choice == "8":
                txn_id = input("Enter Transaction ID to reverse: ").strip()
                reason = input("Reason for reversal: ").strip() or "Customer request"
                target = active.find_transaction(txn_id)
                if target and target.txn_type in (TransactionType.TRANSFER_OUT, TransactionType.TRANSFER_IN):
                    rev_txn, _ = service.reverse_transfer(txn_id, reason=reason)
                else:
                    rev_txn = active.reverse_transaction(txn_id, reason=reason)
                service.save()
                print(format_receipt(rev_txn, active.holder_name))

            elif choice == "9":
                days = int(input("Number of days [default 30]: ").strip() or "30")
                txn = active.apply_interest(days=days)
                service.save()
                print(format_receipt(txn, active.holder_name))

            elif choice == "10":
                if active.status == AccountStatus.ACTIVE:
                    active.freeze()
                    print(f"Account {active.account_number} is now FROZEN.")
                else:
                    active.unfreeze()
                    print(f"Account {active.account_number} is now ACTIVE.")
                service.save()

            elif choice == "11":
                default_name = f"statement_{active.account_number}.csv"
                path = input(f"CSV filename [default {default_name}]: ").strip() or default_name
                saved = active.export_statement_csv(path)
                print(f"Statement exported to {saved}")

            elif choice == "12":
                print("Existing accounts:", ", ".join(service.accounts.keys()))
                sub = input("[S]witch or [C]reate new account? ").strip().upper()
                if sub == "S":
                    acc_no = input("Account number: ").strip()
                    active = service.get_account(acc_no)
                elif sub == "C":
                    acc_no = input("New account number (e.g., ACC1003): ").strip()
                    name = input("Holder name: ").strip()
                    a_type = AccountType(input("Type (SAVINGS/CURRENT) [SAVINGS]: ").strip().upper() or "SAVINGS")
                    bal = Decimal(input("Opening balance (Rs.): ").strip() or "0")
                    pin = input("Set 4-6 digit PIN (or blank for none): ").strip() or None
                    active = service.create_account(acc_no, name, a_type, bal, pin=pin)
                    service.save()
                    print(f"Created and switched to {active.account_number}.")

            elif choice == "0":
                service.save()
                print("Data saved. Thank you for using the Banking Management System.")
                break

            else:
                print("Invalid choice. Please enter a number from 0 to 12.")

        except (BankingError, ValueError) as err:
            print(f"Error: {err}")
        except (KeyboardInterrupt, EOFError):
            service.save()
            print("\nExiting safely. Data saved.")
            break


if __name__ == "__main__":
    main()
