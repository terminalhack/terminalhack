"""FastAPI application factory for the terminalhack web GUI.

Why a factory instead of a module-level :class:`FastAPI` instance?

* Tests need to spin up isolated apps with their own inventory/sessions
  paths via :class:`AppState` overrides, without the side effects of
  importing the module triggering keyring access or filesystem mkdirs.
* The CLI subcommand needs to construct the app *after* validating its
  arguments (token-vs-bind interplay, inventory loading) so error paths
  produce CLI-flavoured exit codes rather than uvicorn tracebacks.
* It keeps the public import surface tiny (:func:`create_app` and
  :class:`AppState`), which means people grepping the codebase find the
  whole story in two files.

Static asset strategy
---------------------
We ship a small bundle of vendor-free JavaScript and a CSS file, plus
HTMX and Tailwind from a CDN by default. Operators in air-gapped
environments can replace the CDN ``<script>`` / ``<link>`` tags with a
file under ``static/vendor/`` and adjust ``base.html``; the rest of the
GUI is intentionally framework-light so it keeps working when those
assets are unavailable.
"""

from __future__ import annotations

import importlib.resources as ir
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import ChoiceLoader, FileSystemLoader
from starlette.exceptions import HTTPException as StarletteHTTPException

from terminalhack import __version__
from terminalhack.plugins import NavItem, edition_label, load_plugins, merged_nav
from terminalhack.web.state import AppState

# Static directories ship inside the package so ``pip install`` users get
# them automatically. We resolve the on-disk path via importlib.resources
# rather than ``__file__`` math so editable installs and zip-imports both
# work.
_PKG_ROOT = Path(str(ir.files("terminalhack.web")))
_STATIC_DIR = _PKG_ROOT / "static"
_TEMPLATES_DIR = _PKG_ROOT / "templates"

#: Where the free edition's "AI 連携は Pro" link points.
PRO_URL = "https://github.com/terminalhack/terminalhack#pro"

#: Left navigation of the free edition. Add-ons insert their own items.
CORE_NAV: tuple[NavItem, ...] = (
    NavItem("home", "/", "Dashboard", "▣"),
    NavItem("inventory", "/inventory", "Inventory", "❒"),
    NavItem("run", "/run", "Run", "▶"),
    NavItem("sessions", "/sessions", "Sessions", "≡"),
    NavItem("diff", "/diff", "Diff", "⇄"),
    NavItem("guardrails", "/guardrails", "Guardrails", "⚠"),
    NavItem("credentials", "/credentials", "Credentials", "⚷"),
)


def create_app(state: AppState) -> FastAPI:
    """Build and return a fresh FastAPI app bound to ``state``.

    The function is *the* place that wires routers, mounts static files,
    installs error handlers, and stashes the :class:`AppState` on
    ``app.state.terminalhack``. Every other module in the web layer
    receives the state through dependency injection rather than reaching
    out to a singleton, which keeps tests and module imports honest.
    """
    # Late import: pulling the route modules at call-time keeps
    # ``import terminalhack.web`` cheap (the CLI command can be advertised
    # in ``--help`` without paying the FastAPI startup cost).
    from terminalhack.web.routes import (
        auth as auth_routes,
    )
    from terminalhack.web.routes import (
        credentials as credentials_routes,
    )
    from terminalhack.web.routes import (
        diff as diff_routes,
    )
    from terminalhack.web.routes import (
        guardrails as guardrails_routes,
    )
    from terminalhack.web.routes import (
        home as home_routes,
    )
    from terminalhack.web.routes import (
        inventory as inventory_routes,
    )
    from terminalhack.web.routes import (
        run as run_routes,
    )
    from terminalhack.web.routes import (
        sessions as sessions_routes,
    )
    from terminalhack.web.runs import RunRegistry

    plugins = load_plugins()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        """Own the :class:`RunRegistry` for the lifetime of the process.

        We instantiate the registry here (after the loop is running, so
        the bounded queues and locks inside :class:`RunSession` get
        their event loop) and tear it down on shutdown so any in-flight
        run is cancelled and its connection pool released. Tests get a
        fresh registry per app instance for free.
        """
        registry = RunRegistry()
        app.state.terminalhack_runs = registry
        # Add-on background services (e.g. Pro's window-less Board agent
        # runs) live exactly as long as the app.
        try:
            async with AsyncExitStack() as stack:
                for plugin in plugins:
                    cm = plugin.web_lifespan(app)
                    if cm is not None:
                        await stack.enter_async_context(cm)
                yield
        finally:
            await registry.aclose()

    app = FastAPI(
        title="terminalhack",
        version=__version__,
        # Hide the auto docs by default — they'd be a misleading
        # contract while the API surface is still solidifying, and
        # operators who need them can flip them on later via env var.
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    # The state lives on ``app.state.terminalhack`` (as opposed to
    # `app.extra` or globals) so handlers can fetch it via the standard
    # FastAPI ``Request.app.state`` accessor.
    app.state.terminalhack = state

    # Templates: shared instance reused by every route module. Jinja2
    # autoescaping is on by default; we add a couple of project-specific
    # filters/globals that virtually every template needs.
    templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))
    # Add-on templates are searched after the core's, so an add-on can't
    # silently replace a core page.
    extra_dirs = [str(d) for p in plugins for d in p.web_template_dirs()]
    if extra_dirs:
        templates.env.loader = ChoiceLoader(
            [FileSystemLoader(str(_TEMPLATES_DIR)), *(FileSystemLoader(d) for d in extra_dirs)]
        )
    templates.env.globals["app_name"] = "terminalhack"
    templates.env.globals["app_version"] = __version__
    templates.env.globals["auth_required"] = state.auth_required
    templates.env.globals["bind_host"] = state.bind_host
    templates.env.globals["bind_port"] = state.bind_port
    templates.env.globals["inventory_path"] = str(state.inventory_path)
    templates.env.globals["nav_items"] = merged_nav(
        CORE_NAV, [item for p in plugins for item in p.nav_items()]
    )
    templates.env.globals["plugin_base_includes"] = [t for p in plugins for t in p.base_includes()]
    templates.env.globals["edition_label"] = edition_label()
    templates.env.globals["has_pro"] = any(p.name == "pro" for p in plugins)
    templates.env.globals["pro_url"] = PRO_URL
    # Custom filters. We keep this list short on purpose — every entry
    # is a tiny piece of project-specific glue, not a general-purpose
    # template language extension. Add new ones only when a value is
    # used in *several* templates.
    templates.env.filters["basename"] = lambda p: Path(str(p)).name
    # We pass ``templates`` through ``app.state`` so route modules can
    # fetch it from inside dependencies without re-instantiating the
    # environment per request (which would re-parse every .html on disk).
    app.state.templates = templates

    # Static assets at /static. ``html=False`` avoids accidental
    # directory listings; ``check_dir=True`` would fail noisily during
    # development if we ever moved the directory.
    if _STATIC_DIR.is_dir():
        app.mount(
            "/static",
            StaticFiles(directory=str(_STATIC_DIR), html=False),
            name="static",
        )

    # Routers ---------------------------------------------------------
    # Order matters only for documentation; FastAPI does longest-match
    # path routing under the hood.
    app.include_router(home_routes.router)
    app.include_router(inventory_routes.router)
    app.include_router(sessions_routes.router)
    app.include_router(run_routes.router)
    app.include_router(diff_routes.router)
    app.include_router(guardrails_routes.router)
    app.include_router(credentials_routes.router)
    app.include_router(auth_routes.router)
    for plugin in plugins:
        plugin.register_web(app)

    # Error handlers --------------------------------------------------
    # We branch on the request's ``Accept`` and ``HX-Request`` headers
    # because this app serves both browser pages and JSON APIs from the
    # same router; users hitting an HTML page expect an HTML 401, not a
    # JSON blob.
    @app.exception_handler(StarletteHTTPException)
    async def _http_exception(request: Request, exc: StarletteHTTPException) -> Response:
        # JSON for explicit JSON consumers (curl, fetch with Accept: application/json,
        # HTMX configured to expect JSON). HTML for everything else.
        accept = request.headers.get("accept", "")
        wants_json = "application/json" in accept and "text/html" not in accept
        if wants_json:
            return JSONResponse(
                {"detail": exc.detail, "status": exc.status_code},
                status_code=exc.status_code,
                headers=exc.headers or None,
            )

        # Auth challenge: redirect browsers to the login form. Preserve
        # the original target so the form can bounce them back.
        if exc.status_code == 401 and state.auth_required:
            target = request.url.path
            if request.url.query:
                target = f"{target}?{request.url.query}"
            return RedirectResponse(
                f"/auth/login?next={_quote(target)}",
                status_code=303,
            )

        body = templates.get_template("error.html").render(
            request=request,
            status=exc.status_code,
            detail=exc.detail,
            # ``title`` and ``nav`` are required by base.html; we set
            # ``nav=""`` so no sidebar item is highlighted on errors.
            title=f"Error {exc.status_code}",
            nav="",
        )
        return HTMLResponse(
            body,
            status_code=exc.status_code,
            headers=exc.headers or None,
        )

    return app


def _quote(value: str) -> str:
    """URL-encode ``value`` for use in a query string.

    Pulled out as a tiny helper so the import sits next to the only
    place we need it (avoids dragging :mod:`urllib.parse` into the
    module-level imports just for one line).
    """
    from urllib.parse import quote

    return quote(value, safe="")
