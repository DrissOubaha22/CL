"""Applying the per-tenant migration history to each tenant schema.

One revision history (``migrations_tenant``), applied independently to every
tenant schema, with the Alembic version table stored *inside* that schema.
A tenant can therefore lag or be migrated alone, which is the point of
schema-per-tenant: no global lock, no all-or-nothing deploy.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import structlog
from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import Engine, text

from aegis.config import Settings, get_settings
from aegis.db.base import TENANT_SCHEMA_TOKEN, get_engine
from aegis.db.models.control import Tenant

log = structlog.get_logger(__name__)

#: Schema used only to autogenerate revisions: it is literally the
#: placeholder name, so Alembic's comparison - which ignores the translate
#: map - sees the models and the reflection on the same schema.
AUTOGENERATE_SCHEMA = TENANT_SCHEMA_TOKEN

__all__ = [
    "AUTOGENERATE_SCHEMA",
    "TenantMigrationState",
    "head_revision",
    "tenant_alembic_config",
    "tenant_migration_root",
    "tenant_revision",
    "upgrade_all_tenants",
    "upgrade_tenant",
]

#: The source tree's root, when the package is installed editable or run
#: from a checkout.  Wrong for a wheel installed into site-packages, which
#: is why it is only one of the candidates below.
_SOURCE_ROOT = Path(__file__).resolve().parents[3]

#: Files the per-tenant migrations need, relative to whichever root holds
#: them.
_TENANT_INI_NAME = "alembic_tenant.ini"
_TENANT_SCRIPTS_NAME = "migrations_tenant"


def _holds_migrations(root: Path) -> bool:
    return (root / _TENANT_INI_NAME).is_file() and (root / _TENANT_SCRIPTS_NAME).is_dir()


def tenant_migration_root(settings: Settings | None = None) -> Path:
    """The directory holding ``alembic_tenant.ini`` and ``migrations_tenant``.

    The package is importable from ``site-packages``, so these files cannot
    be located relative to this module: a wheel installed into
    ``site-packages/aegis/`` would point three directories up, at the Python
    library root.  The container image, for one, installs the package and
    copies the migrations beside its working directory.

    ``migrations_dir``, when set, is **authoritative**: if it does not hold
    the files, this raises rather than searching on.  Silently migrating
    tenants from a different revision history than the operator named is a
    worse outcome than refusing to run.  With nothing named, the working
    directory is tried, then the source tree.

    Raises:
        FileNotFoundError: naming where it looked, because the answer is
            always "put them there" and the message should say where.
    """
    config = settings or get_settings()

    if config.migrations_dir:
        named = Path(config.migrations_dir)
        if _holds_migrations(named):
            return named
        raise FileNotFoundError(
            f"AEGIS_MIGRATIONS_DIR points at {named}, which does not hold "
            f"{_TENANT_INI_NAME} and {_TENANT_SCRIPTS_NAME}/"
        )

    tried = [Path.cwd(), _SOURCE_ROOT]
    for root in tried:
        if _holds_migrations(root):
            return root

    looked = ", ".join(str(root) for root in tried)
    raise FileNotFoundError(
        f"cannot find {_TENANT_INI_NAME} and {_TENANT_SCRIPTS_NAME}/; looked in: "
        f"{looked}. Run from the project directory, or set AEGIS_MIGRATIONS_DIR."
    )


@dataclass(slots=True)
class TenantMigrationState:
    """Where one tenant's schema stands against the head revision."""

    slug: str
    schema_name: str
    current: str | None
    head: str | None

    @property
    def up_to_date(self) -> bool:
        return self.current == self.head


def tenant_alembic_config(schema: str, dsn: str | None = None) -> Config:
    """An Alembic config pointed at one tenant schema."""
    root = tenant_migration_root()
    config = Config(str(root / _TENANT_INI_NAME))
    config.set_main_option("script_location", str(root / _TENANT_SCRIPTS_NAME))
    if dsn:
        config.set_main_option("sqlalchemy.url", dsn)
    config.attributes["tenant_schema"] = schema
    return config


def head_revision() -> str | None:
    """The newest revision in the per-tenant history."""
    config = tenant_alembic_config(schema="__head_lookup__")
    script = ScriptDirectory.from_config(config)
    return script.get_current_head()


def tenant_revision(tenant: Tenant, *, engine: Engine | None = None) -> str | None:
    """The revision a tenant's schema is currently at, or ``None``."""
    bind = engine or get_engine()
    with bind.connect() as connection:
        exists = connection.execute(
            text("SELECT 1 FROM information_schema.schemata WHERE schema_name = :s"),
            {"s": tenant.schema_name},
        ).first()
        if exists is None:
            return None
        context = MigrationContext.configure(
            connection, opts={"version_table_schema": tenant.schema_name}
        )
        return context.get_current_revision()


def upgrade_tenant(
    tenant: Tenant,
    *,
    revision: str = "head",
    engine: Engine | None = None,
) -> TenantMigrationState:
    """Bring one tenant's schema up to ``revision``.

    Idempotent: a schema already at the target revision is left untouched.
    """
    bind = engine or get_engine()
    dsn = bind.url.render_as_string(hide_password=False)

    config = tenant_alembic_config(tenant.schema_name, dsn=dsn)
    command.upgrade(config, revision)

    state = TenantMigrationState(
        slug=tenant.slug,
        schema_name=tenant.schema_name,
        current=tenant_revision(tenant, engine=bind),
        head=head_revision(),
    )
    log.info(
        "tenant.migrated",
        slug=tenant.slug,
        schema=tenant.schema_name,
        revision=state.current,
    )
    return state


def upgrade_all_tenants(
    tenants: list[Tenant],
    *,
    revision: str = "head",
    engine: Engine | None = None,
) -> list[TenantMigrationState]:
    """Fan the migration out across tenants.

    One tenant failing does not stop the others - with isolated schemas a
    partial rollout is a recoverable state, not a corrupt one - but the
    exception is re-raised once every tenant has been attempted.
    """
    states: list[TenantMigrationState] = []
    failures: list[tuple[str, Exception]] = []

    for tenant in tenants:
        try:
            states.append(upgrade_tenant(tenant, revision=revision, engine=engine))
        except Exception as exc:
            log.error("tenant.migration_failed", slug=tenant.slug, error=str(exc))
            failures.append((tenant.slug, exc))

    if failures:
        names = ", ".join(slug for slug, _ in failures)
        raise RuntimeError(f"tenant migrations failed for: {names}") from failures[0][1]
    return states


def autogenerate_revision(message: str, *, engine: Engine | None = None) -> None:
    """Generate a new per-tenant revision from the current models.

    Brings the dedicated :data:`AUTOGENERATE_SCHEMA` up to head, then diffs
    the models against it.  Developer tooling, not a runtime path.
    """
    bind = engine or get_engine()
    dsn = bind.url.render_as_string(hide_password=False)
    config = tenant_alembic_config(AUTOGENERATE_SCHEMA, dsn=dsn)
    command.upgrade(config, "head")
    command.revision(config, message=message, autogenerate=True)
