"""Things that break when the package is installed rather than checked out.

The package is importable from ``site-packages``, so anything located
relative to a module's ``__file__`` is wrong in a wheel.  These guard the
cases that broke: the container image installs the package and copies the
migrations beside its working directory, three directories away from where
the module sits.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis.config import Settings, get_settings
from aegis.db.tenant_migrations import tenant_migration_root


def _make_migration_tree(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "alembic_tenant.ini").write_text("[alembic]\n")
    (root / "migrations_tenant").mkdir()
    (root / "migrations_tenant" / "env.py").write_text("")
    return root


class TestTenantMigrationRoot:
    def test_found_in_the_working_directory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """What the container image relies on: files beside the WORKDIR."""
        _make_migration_tree(tmp_path)
        monkeypatch.chdir(tmp_path)

        assert tenant_migration_root(Settings()) == tmp_path

    def test_an_explicit_setting_wins(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        elsewhere = _make_migration_tree(tmp_path / "elsewhere")
        cwd = _make_migration_tree(tmp_path / "cwd")
        monkeypatch.chdir(cwd)

        root = tenant_migration_root(Settings(migrations_dir=str(elsewhere)))
        assert root == elsewhere

    def test_the_source_tree_is_the_fallback(self) -> None:
        """Running from a checkout, or an editable install."""
        root = tenant_migration_root(Settings())
        assert (root / "alembic_tenant.ini").is_file()
        assert (root / "migrations_tenant").is_dir()

    def test_an_explicit_setting_that_is_wrong_raises(self, tmp_path: Path) -> None:
        """It is authoritative: searching on would migrate tenants from a
        different revision history than the operator named."""
        empty = tmp_path / "empty"
        empty.mkdir()

        with pytest.raises(FileNotFoundError, match="AEGIS_MIGRATIONS_DIR"):
            tenant_migration_root(Settings(migrations_dir=str(empty)))

    def test_half_a_migration_tree_is_refused(self, tmp_path: Path) -> None:
        """Half a tree is worse than none: it would fail later and deeper."""
        (tmp_path / "alembic_tenant.ini").write_text("[alembic]\n")

        with pytest.raises(FileNotFoundError):
            tenant_migration_root(Settings(migrations_dir=str(tmp_path)))

    def test_the_error_names_where_it_looked(self, tmp_path: Path) -> None:
        """The answer is always "put them there", so say where "there" is."""
        empty = tmp_path / "empty"
        empty.mkdir()

        with pytest.raises(FileNotFoundError) as err:
            tenant_migration_root(Settings(migrations_dir=str(empty)))

        assert str(empty) in str(err.value)


class TestCeleryPool:
    """Celery's default pool forks, and Windows has no fork()."""

    def test_the_default_suits_the_platform(self) -> None:
        import sys

        expected = "solo" if sys.platform == "win32" else "prefork"
        assert Settings().celery_pool == expected

    def test_it_can_be_overridden(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A deployment may want gevent or threads for its own reasons."""
        monkeypatch.setenv("AEGIS_CELERY_POOL", "threads")
        assert Settings().celery_pool == "threads"

    def test_the_app_uses_it(self) -> None:
        from aegis.tasks import celery_app

        assert celery_app.conf.worker_pool == get_settings().celery_pool
