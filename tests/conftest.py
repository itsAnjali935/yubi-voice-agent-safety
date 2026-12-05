"""Shared pytest fixtures for voice_audit test suite."""

from pathlib import Path
import pytest

from voice_audit.config import AuditConfig, DEFAULT_RULES_PATH
from voice_audit.processor import AuditProcessor
from voice_audit.rules import RuleEngine, load_ruleset
from voice_audit.storage import SQLiteAuditStore


@pytest.fixture(scope="session")
def rules_path() -> Path:
    return DEFAULT_RULES_PATH


@pytest.fixture(scope="session")
def default_ruleset(rules_path: Path):
    return load_ruleset(rules_path)


@pytest.fixture(scope="session")
def default_engine(default_ruleset) -> RuleEngine:
    return RuleEngine(default_ruleset)


@pytest.fixture()
def sqlite_store(tmp_path: Path) -> SQLiteAuditStore:
    store = SQLiteAuditStore(tmp_path / "test_audit.db")
    yield store
    store.close()


@pytest.fixture()
def processor(default_engine: RuleEngine, sqlite_store: SQLiteAuditStore) -> AuditProcessor:
    return AuditProcessor(
        engine=default_engine,
        store=sqlite_store,
        config=AuditConfig(),
    )
