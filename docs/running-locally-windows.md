# Running Aegis locally on Windows

Three routes:

* **Route 0** — no Docker and no virtualization. Native PostgreSQL and
  Python; everything works except the background scheduler.
* **Route 1** — Docker Desktop. The whole system up with one command, but
  Docker on Windows needs WSL 2 or Hyper-V.
* **Route 2** — Docker for the two servers, Python on Windows for the code.
  The best one for editing and debugging.

Nothing in the source is POSIX-specific — no `fork`, no `signal`, no
hardcoded `/` paths — so all three work. Three things did need changing and
are already fixed in this repository; they are listed in "What was changed"
at the end.

---

## Route 0 — no Docker, no virtualization at all

Docker running **Linux** containers always needs a Linux kernel, so on
Windows it always sits on WSL 2 or Hyper-V. Both are virtualization, and
both need it enabled in the BIOS and in Windows features. Windows containers
exist but cannot run `postgres:16-alpine` or `python:3.12-slim`, so there is
no Docker route that avoids it.

**You do not need Docker.** Two native installers cover almost everything:

| Thing | Native on Windows? | Needed for |
| --- | --- | --- |
| Python 3.11+ | yes, MSI installer | everything |
| PostgreSQL 16 | yes, MSI installer, runs as a Windows service | everything |
| Redis | **no** supported native build | only the Celery worker and scheduler |

Redis is the only gap, and it is narrower than it looks. The CLI, the API and
**the entire test suite run without a broker**: nothing in `aegis.cli` or
`aegis.api` imports Celery, and the 672 tests pass with nothing listening on
6379. A broker is needed only when you want `celery worker` and `celery beat`
to run the pipeline on a schedule instead of you running it by hand.

So without any virtualization you can:

* create tenants, import inventory, sync the intel feeds;
* match, verify, score, draft and route bulletins — every step, by hand,
  through `aegis <command>`;
* serve the API and browse `/docs`;
* run every test.

What you cannot do is let the scheduler drive those steps for you. If you
want that too, the options are a Redis-compatible server that runs natively
on Windows, or running the worker inside WSL while the rest stays native —
either way it is the only piece that needs one.

Follow Route 2 below and **skip the `docker compose up -d postgres redis`
step**: install PostgreSQL from its MSI instead, and create the database
with `createdb -U postgres aegis`. Everything after that is identical.

---

## Route 1 — Docker Desktop (everything, no Python on your machine)

What you need: **Docker Desktop for Windows** with the WSL 2 backend, and
nothing else. No Python, no PostgreSQL, no Redis on your machine.

### 1.1 Get the code

```powershell
git clone https://github.com/DrissOubaha22/CL.git
```

```powershell
cd CL
```

### 1.2 Write the .env first — before the first `up`

Do this before starting anything. The API refuses to boot without an SSO
issuer (spec §11) and exits immediately; start the stack without a `.env`
and its container dies while everything else comes up.

```powershell
Copy-Item .env.example .env
```

Then open it and set the issuer. A placeholder is fine to get the server up
and `/health` and `/docs` reachable; tenant endpoints will reject tokens it
cannot verify against that issuer, which is the point.

```powershell
notepad .env
```

```
AEGIS_OIDC_ISSUER=https://idp.example.com
AEGIS_OIDC_AUDIENCE=aegis-api
```

Compose uses a `.env` in two unrelated ways: for **interpolation** of
`${VAR}` inside `docker-compose.yml`, and as an **`env_file`** handed to the
container. The second only happens if the compose file says so — this one
does, for every application service, so adding a setting to `.env` does not
mean editing compose.

One thing to know: **the database and broker URLs in `.env` are ignored,
deliberately.** `.env.example` points at `localhost:5432`, which is right
for Route 2 and wrong inside a container, where the server is reachable as
`postgres`. Compose gives `environment:` precedence over `env_file:`, and
compose sets those three URLs under `environment:` — so a `.env` written for
a host-side run cannot break the containers.

### 1.3 Build and start

```powershell
docker compose up --build
```

The first build takes a few minutes. Expect these, in any order, each
prefixed with its service name:

```
postgres-1  | database system is ready to accept connections
redis-1     | Ready to accept connections tcp
migrate-1   | Running upgrade  -> ...
migrate-1 exited with code 0
worker-1    | celery@... ready.
beat-1      | beat: Starting...
api-1       | Uvicorn running on http://0.0.0.0:8000
```

**`migrate-1 exited with code 0` is success, not a crash.** That service is
a one-shot: it applies the global migrations and stops. `code 0` means it
finished cleanly. A non-zero code there is the one that matters.

Leave the window running — it is your log console. Open a second PowerShell
in the same directory for everything below.

### 1.4 Check it is alive

```powershell
curl http://localhost:8000/health
```

`/health` needs no token and says nothing else. Every tenant endpoint needs
one.

### 1.5 Run CLI commands — use the `cli` service

```powershell
docker compose run --rm cli tenant create acme --name "Acme Corp"
```

**It must be `cli`, not `api`.** `docker compose run SERVICE ...` replaces
the *command*, not the *entrypoint*, and `api` sets its entrypoint to
`aegis serve ...` — so anything typed there is appended to the server's
arguments rather than replacing them. The `cli` service exists for this: it
keeps the image's own `ENTRYPOINT ["aegis"]`, so what follows the service
name is the subcommand. It sits behind a `cli` profile, so `docker compose
up` does not start it, and it depends on the migrations, so the command
above works from a cold start.

### 1.6 Run the pipeline end to end

Create an inventory file in the project directory:

```powershell
@"
hostname,product,version,port,evidence,criticality,source
vpn.example.com,FortiOS,7.4.1,443,answered_publicly,high,asm
lab.example.com,FortiOS,7.4.1,443,seen_internally,low,scanner
"@ | Set-Content -Encoding utf8 inventory.csv
```

The project directory is mounted read-only at `/data` in the `cli` service,
so refer to the file by that path — a Windows path means nothing inside a
container:

```powershell
docker compose run --rm cli inventory import acme /data/inventory.csv
```

Pull the intel feeds. This needs outbound HTTPS to `cisa.gov`,
`api.first.org` and `services.nvd.nist.gov`:

```powershell
docker compose run --rm cli intel sync --source cisa_kev
```

```powershell
docker compose run --rm cli match run --slug acme
```

```powershell
docker compose run --rm cli case assess --slug acme
```

```powershell
docker compose run --rm cli bulletin generate --slug acme
```

```powershell
docker compose run --rm cli bulletin list acme
```

### 1.7 What to expect on a first run

`AEGIS_LLM_ENABLED` and `AEGIS_VERIFICATION_ENABLED` default to `false` in
`docker-compose.yml`, which is *not* the application's own default. The
first would call a model and bill an account; the second sends real network
probes to whatever hostnames the inventory names.

Both steps above still work with them off, and degrade rather than fail:

* `case assess` probes nothing, so every match keeps the `unverified` flag
  matching gave it. Only a successful check clears it, and while it is there
  the tier is capped at Medium (spec §5.3) and routing adds
  `exposure_unverified` as a review reason — so expect modest tiers and
  bulletins queued for review rather than auto-issued. Designed behaviour,
  not a failure.
* `bulletin generate` writes the same facts in deterministic prose instead
  of asking a model, and marks the draft as not model-written.

Turn each on in `.env` when you mean to:

```
AEGIS_LLM_ENABLED=true
ANTHROPIC_API_KEY=sk-ant-...
```

A running container keeps the environment it started with, so recreate the
services after editing `.env`:

```powershell
docker compose up -d --force-recreate
```

### 1.8 Useful while it is running

```powershell
docker compose ps
```

That is the quickest way to see which services are up and which exited.

```powershell
docker compose logs -f api
```

```powershell
docker compose exec postgres psql -U aegis -c "\dn"
```

That lists the schemas: `intel`, `control`, and one `tenant_<slug>` per
tenant — the isolation is visible there.

Stop, keeping the database:

```powershell
docker compose down
```

Stop and delete the database too:

```powershell
docker compose down -v
```

---

## Route 2 — Python on Windows directly

### 2.1 What you need

| Thing | How |
| --- | --- |
| Python 3.11+ | <https://python.org/downloads> — tick "Add python.exe to PATH" |
| PostgreSQL 16 | Docker (below), or <https://postgresql.org/download/windows> |
| Redis | **Docker** — there is no supported native Redis for Windows |

Redis is only needed for the Celery worker and scheduler. The CLI, the API
and the tests do not use it, so you can skip it until you want background
jobs.

The simplest mix is Docker for the two servers and Python on Windows for the
code. This needs no `.env` — only the API service requires settings, and it
is not being started:

```powershell
docker compose up -d postgres redis
```

### 2.2 Set up the project

```powershell
py -3.12 -m venv .venv
```

```powershell
.\.venv\Scripts\Activate.ps1
```

If PowerShell refuses to run the activation script, allow signed local
scripts for your user once:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

```powershell
pip install -e ".[dev]"
```

Every dependency has a Windows wheel. `uvicorn[standard]` pulls `uvloop`
only on non-Windows, so nothing tries to compile.

### 2.3 Configure

```powershell
Copy-Item .env.example .env
```

The defaults in `.env.example` point at `localhost:5432` and
`localhost:6379`, which is where the compose services above publish. Set
these for a first run:

```
AEGIS_DATABASE_DSN=postgresql+psycopg://aegis:aegis@localhost:5432/aegis
AEGIS_OIDC_ISSUER=https://idp.example.com
AEGIS_OIDC_AUDIENCE=aegis-api
AEGIS_LLM_ENABLED=false
AEGIS_VERIFICATION_ENABLED=false
```

### 2.4 Create the database and migrate

With the Docker Postgres running, the database `aegis` already exists (the
compose file creates it). With a native install, create it first:

```powershell
createdb -U postgres aegis
```

Then:

```powershell
alembic upgrade head
```

### 2.5 Try it end to end

```powershell
aegis tenant create acme --name "Acme Corp"
```

Create an inventory file. Any text editor will do — the loader accepts CSV
with CRLF line endings:

```powershell
@"
hostname,product,version,port,evidence,criticality,source
vpn.example.com,FortiOS,7.4.1,443,answered_publicly,high,asm
lab.example.com,FortiOS,7.4.1,443,seen_internally,low,scanner
"@ | Set-Content -Encoding utf8 inventory.csv
```

```powershell
aegis inventory import acme inventory.csv
```

The intel feeds need outbound internet. If you have it:

```powershell
aegis intel sync --source cisa_kev
```

Then match, score and draft:

```powershell
aegis match run --slug acme
```

```powershell
aegis case assess --slug acme
```

```powershell
aegis bulletin generate --slug acme
```

```powershell
aegis bulletin list acme
```

### 2.6 Run the API

```powershell
aegis serve --port 8000
```

Open <http://localhost:8000/docs>. Every tenant endpoint needs a bearer
token from your identity provider; `/health` does not, and is the quickest
check that it is up.

### 2.7 Run the tests

Unit tests need nothing:

```powershell
pytest tests/unit -q
```

Integration tests need PostgreSQL. Point them at a **separate** database —
they drop and recreate schemas:

```powershell
createdb -U postgres aegis_test
```

```powershell
$env:AEGIS_TEST_DSN = "postgresql+psycopg://aegis:aegis@localhost:5432/aegis_test"
```

```powershell
pytest -q
```

Without `AEGIS_TEST_DSN` the integration tests are skipped rather than
failed, so `pytest -q` is always a valid thing to run.

### 2.8 Background jobs

Celery's default worker pool forks, and Windows has no `fork()`. The
configuration already picks `solo` on Windows, so this just works:

```powershell
celery -A aegis.tasks worker -Q intel -l info
```

```powershell
celery -A aegis.tasks beat -l info
```

`solo` runs one task at a time. For local work that is usually what you
want; `AEGIS_CELERY_POOL=threads` gives concurrency if you need it.

---

## Things that will bite you

**PowerShell sets environment variables differently.** `$env:NAME = "value"`,
not `NAME=value`, and it applies to the current window only. Prefer putting
settings in `.env`, which the application reads directly.

**`psql`, `createdb` and `alembic` must be on PATH.** The PostgreSQL
installer does not add its `bin` directory by default. Either add it, or use
`docker compose exec postgres psql -U aegis` instead.

**Git may rewrite line endings.** Harmless for Python and for the CSV
loader. If you see odd behaviour in a file you edited in Notepad, check it
was saved as UTF-8.

**The verification probes send real packets.** `aegis case assess` connects
to whatever hostnames your inventory names, on the port it names. The
guardrails refuse private and non-routable addresses by default, but the
honest advice for a first run is to leave `AEGIS_VERIFICATION_ENABLED=false`
until you are probing something you own.

**The intel feeds need outbound HTTPS** to `cisa.gov`, `api.first.org` and
`services.nvd.nist.gov`. Behind a corporate proxy, set `HTTPS_PROXY`.

---

## What was changed to make this work

Two real defects surfaced in the application while checking the Windows
paths, both fixed:

1. **The per-tenant migration files were located relative to the module.**
   That is correct for a checkout but wrong for an installed wheel — which
   is exactly what the container image builds, so `aegis tenant create`
   would have failed inside Docker. They are now looked for in
   `AEGIS_MIGRATIONS_DIR` if set (authoritative — a wrong value raises
   rather than silently using a different revision history), then the
   working directory, then the source tree.

2. **Celery's worker pool.** The default forks; Windows cannot. The pool now
   defaults to `solo` there and `prefork` elsewhere, overridable with
   `AEGIS_CELERY_POOL`.

Both are covered by `tests/unit/test_packaging.py`.

`docker-compose.yml` needed four fixes of its own, all found by reading it
against the commands this guide gives:

3. **`AEGIS_OIDC_ISSUER` was required with `${VAR:?...}`.** Compose
   interpolates when it *parses* the file, so that broke
   `docker compose up postgres` for anyone who only wanted the database. It
   is now passed through empty, and the API raises its own clearer error.

4. **There was no service you could run a CLI command against.** Every
   service overrode the entrypoint, and `docker compose run` replaces the
   command, not the entrypoint — so `run api aegis tenant create acme` would
   have run `aegis serve --host 0.0.0.0 --port 8000 aegis tenant create acme`.
   The `cli` service keeps the image's `ENTRYPOINT ["aegis"]`, sits behind a
   profile, and depends on the migrations.

5. **Nothing in `.env` reached the containers.** `environment:` named four
   variables and there was no `env_file:`, so a `.env` was used only for
   `${...}` interpolation. Setting `AEGIS_LLM_ENABLED=false` there — as an
   earlier version of this guide instructed — had no effect, and a first
   `docker compose up` would have had the model calls and the network probes
   *enabled*. The application services now read `.env` as an `env_file`, and
   the two toggles default to `false` in compose.

6. **`aegis inventory import` had no way to see your file.** It takes a
   path, and a host path means nothing in a container. The project directory
   is now mounted read-only at `/data` in the `cli` service.

And one found only by running the stack, which no amount of reading the
compose file would have caught:

7. **`celery beat` could not start at all.** It persists its schedule to a
   file, by default in the working directory, and `/app` is root-owned while
   the container runs as uid 10001 — so beat died on
   `[Errno 13] Permission denied: 'celerybeat-schedule'` every time, in any
   deployment of this image, not just locally. The image now creates
   `/var/lib/aegis` owned by that user, beat is pointed at it with
   `--schedule`, and a named volume keeps the schedule across restarts so it
   does not re-fire everything on each boot.
