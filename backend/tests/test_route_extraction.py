"""Route extraction (plan task 2.4): one fixture app per framework family."""

from __future__ import annotations

from pathlib import Path

import pytest

from engines.api_testing.routes import Route, extract_routes, probe_template, routes_for_files

DATASETS = Path(__file__).resolve().parents[2] / "benchmarks" / "datasets"


def _write(root: Path, files: dict[str, str]) -> str:
    for rel, body in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    return str(root)


def _triples(routes: list[Route]) -> set[tuple[str, str, tuple[str, ...]]]:
    return {(r.method, r.template, r.guards) for r in routes}


def _extract(tmp_path: Path, files: dict[str, str]) -> list[Route]:
    return extract_routes(_write(tmp_path, files))


def test_should_resolve_mounted_express_routers_and_guards_when_app_uses_prefix(tmp_path):
    routes = _extract(
        tmp_path,
        {
            "routes/users.js": (
                "const express = require('express');\n"
                "const router = express.Router();\n"
                "router.get('/', list);\n"
                "router.get('/:id', isAuthenticated, show);\n"
                "router.route('/:id/posts').get(listPosts).post(requireAuth(), createPost);\n"
                "module.exports = router;\n"
            ),
            "app.js": (
                "const express = require('express');\n"
                "const users = require('./routes/users');\n"
                "const app = express();\n"
                "app.use('/api/users', users);\n"
                "app.get('/health', (req, res) => res.send('ok'));\n"
                "app.delete('/api/admin/:id', requireAdmin, remove);\n"
                "// app.get('/commented', nope);\n"
                "/* app.post('/block-commented', nope); */\n"
                "app.use('/internal', requireAuth());\n"
                "app.get('/internal/stats', stats);\n"
            ),
        },
    )
    assert _triples(routes) == {
        ("GET", "/health", ()),
        ("GET", "/api/users", ()),
        ("GET", "/api/users/{id}", ("isAuthenticated",)),
        ("GET", "/api/users/{id}/posts", ()),
        ("POST", "/api/users/{id}/posts", ("requireAuth",)),
        ("DELETE", "/api/admin/{id}", ("requireAdmin",)),
        ("GET", "/internal/stats", ("requireAuth",)),
    }
    assert {r.framework for r in routes} == {"express"}
    health = next(r for r in routes if r.template == "/health")
    assert (health.file, health.line) == ("app.js", 5)


def test_should_expand_template_loops_and_array_paths_when_express_registers_dynamically(tmp_path):
    routes = _extract(
        tmp_path,
        {
            "server.js": (
                "const app = require('express')();\n"
                "const pages = ['a1', 'a2'];\n"
                "const BASE = '/v1';\n"
                "for (const page of pages) {\n"
                "  app.get(`/tutorial/${page}`, render);\n"
                "}\n"
                "app.post([`${BASE}/x`, '/y'], handler);\n"
                "app.options('*', cors());\n"
                "config.get('application.name');\n"
            )
        },
    )
    assert _triples(routes) == {
        ("GET", "/tutorial/a1", ()),
        ("GET", "/tutorial/a2", ()),
        ("POST", "/v1/x", ()),
        ("POST", "/y", ()),
    }


def test_should_resolve_fastify_plugin_prefix_and_hook_guards(tmp_path):
    routes = _extract(
        tmp_path,
        {
            "plugin.js": (
                "module.exports = async function (fastify) {\n"
                "  fastify.get('/items', { preHandler: [authenticate] }, async () => []);\n"
                "  fastify.route({ method: ['PUT', 'PATCH'], url: '/items/:id', onRequest: verifyJwt, handler });\n"
                "};\n"
            ),
            "server.js": (
                "const fastify = require('fastify')();\n"
                "fastify.register(require('./plugin'), { prefix: '/v1' });\n"
            ),
        },
    )
    assert _triples(routes) == {
        ("GET", "/v1/items", ("authenticate",)),
        ("PUT", "/v1/items/{id}", ("verifyJwt",)),
        ("PATCH", "/v1/items/{id}", ("verifyJwt",)),
    }
    assert {r.framework for r in routes} == {"fastify"}


def test_should_combine_controller_prefix_and_guards_when_nest_decorators_are_used(tmp_path):
    routes = _extract(
        tmp_path,
        {
            "src/main.ts": "app.setGlobalPrefix('api');\n",
            "src/cats.controller.ts": (
                "@Controller('cats')\n"
                "@UseGuards(AuthGuard)\n"
                "export class CatsController {\n"
                "  @Get()\n"
                "  findAll() { return []; }\n"
                "  @Get(':id') @UseGuards(RolesGuard)\n"
                "  findOne(@Param('id') id: string) { return {}; }\n"
                "  @Post()\n"
                "  @Public()\n"
                "  create(@Body() dto: CreateCatDto) {}\n"
                "}\n"
            ),
        },
    )
    assert _triples(routes) == {
        ("GET", "/api/cats", ("@UseGuards(AuthGuard)",)),
        ("GET", "/api/cats/{id}", ("@UseGuards(AuthGuard)", "@UseGuards(RolesGuard)")),
        ("POST", "/api/cats", ("@UseGuards(AuthGuard)", "@Public()")),
    }


def test_should_apply_blueprint_prefixes_when_flask_registers_blueprints(tmp_path):
    routes = _extract(
        tmp_path,
        {
            "app.py": (
                "from flask import Flask, Blueprint\n"
                "from flask_login import login_required\n"
                "from views.orders import orders_bp\n"
                "app = Flask(__name__)\n"
                "users = Blueprint('users', __name__, url_prefix='/users')\n"
                "admin = Blueprint('admin', __name__, url_prefix='/admin')\n"
                "@users.route('/<int:uid>', methods=['GET', 'DELETE'])\n"
                "@login_required\n"
                "def user(uid): ...\n"
                "@admin.get('/stats')\n"
                "@roles_required('admin')\n"
                "def stats(): ...\n"
                "@app.route('/ping')\n"
                "def ping(): ...\n"
                "app.register_blueprint(users, url_prefix='/api')\n"
                "app.register_blueprint(admin)\n"
                "app.register_blueprint(orders_bp, url_prefix='/api/v2')\n"
            ),
            "views/orders.py": (
                "from flask import Blueprint\n"
                "orders_bp = Blueprint('orders', __name__, url_prefix='/orders')\n"
                "@orders_bp.post('/<order_id>/cancel')\n"
                "def cancel(order_id): ...\n"
            ),
        },
    )
    assert _triples(routes) == {
        ("GET", "/api/{uid}", ("login_required",)),
        ("DELETE", "/api/{uid}", ("login_required",)),
        ("GET", "/admin/stats", ("roles_required('admin')",)),
        ("GET", "/ping", ()),
        ("POST", "/api/v2/{order_id}/cancel", ()),
    }


def test_should_resolve_router_prefixes_and_dotted_imports_when_fastapi_includes_routers(tmp_path):
    routes = _extract(
        tmp_path,
        {
            "app/main.py": (
                "from fastapi import FastAPI, Depends\n"
                "from app.api.v1 import users\n"
                "from app.api.v1.admin import router as admin_router\n"
                "import app.api.v1.items as items_mod\n"
                "app = FastAPI()\n"
                "app.include_router(users.router, prefix='/api/v1')\n"
                "app.include_router(admin_router, prefix='/admin', dependencies=[Depends(require_admin)])\n"
                "app.include_router(items_mod.router)\n"
                "@app.get('/health')\n"
                "def health(): ...\n"
            ),
            "app/api/v1/users.py": (
                "from fastapi import APIRouter, Depends\n"
                "router = APIRouter(prefix='/users')\n"
                "@router.get('/{user_id}')\n"
                "async def get_user(user_id: int, me=Depends(get_current_user)): ...\n"
                "@router.post('/')\n"
                "async def create(): ...\n"
            ),
            "app/api/v1/admin.py": (
                "from fastapi import APIRouter\n"
                "router = APIRouter()\n"
                "@router.delete('/{id}')\n"
                "def remove(id: int): ...\n"
            ),
            "app/api/v1/items.py": (
                "from fastapi import APIRouter\n"
                "router = APIRouter(prefix='/items')\n"
                "@router.get('')\n"
                "def items(): ...\n"
            ),
        },
    )
    assert _triples(routes) == {
        ("GET", "/health", ()),
        ("GET", "/api/v1/users/{user_id}", ("Depends(get_current_user)",)),
        ("POST", "/api/v1/users", ()),
        ("DELETE", "/admin/{id}", ("Depends(require_admin)",)),
        ("GET", "/items", ()),
    }


def test_should_follow_include_chains_when_django_urlconfs_nest(tmp_path):
    routes = _extract(
        tmp_path,
        {
            "proj/urls.py": (
                "from django.urls import path, include\n"
                "urlpatterns = [\n"
                "    path('admin/', admin.site.urls),\n"
                "    path('api/', include('shop.urls')),\n"
                "    path('health/', views.health),\n"
                "]\n"
            ),
            "shop/urls.py": (
                "from django.urls import path, re_path, include\n"
                "from rest_framework.routers import DefaultRouter\n"
                "router = DefaultRouter()\n"
                "router.register(r'orders', OrderViewSet)\n"
                "urlpatterns = [\n"
                "    path('items/', views.items),\n"
                "    path('items/<int:pk>/', login_required(views.item)),\n"
                "    re_path(r'^legacy/(?P<slug>[\\w-]+)/$', views.legacy),\n"
                "    path('v2/', include(router.urls)),\n"
                "]\n"
            ),
        },
    )
    assert _triples(routes) == {
        ("ANY", "/admin/", ()),
        ("ANY", "/health/", ()),
        ("ANY", "/api/items/", ()),
        ("ANY", "/api/items/{pk}/", ("login_required",)),
        ("ANY", "/api/legacy/{slug}/", ()),
        ("GET", "/api/v2/orders/", ()),
        ("POST", "/api/v2/orders/", ()),
        ("GET", "/api/v2/orders/{pk}/", ()),
        ("PUT", "/api/v2/orders/{pk}/", ()),
        ("PATCH", "/api/v2/orders/{pk}/", ()),
        ("DELETE", "/api/v2/orders/{pk}/", ()),
    }


def test_should_join_class_and_method_mappings_when_spring_controller_is_annotated(tmp_path):
    routes = _extract(
        tmp_path,
        {
            "src/main/java/AccountController.java": (
                "@RestController\n"
                "@RequestMapping(Paths.BASE + \"/accounts\")\n"
                "public class AccountController {\n"
                "    @GetMapping(\"/{id}\") @PreAuthorize(\"hasRole('USER')\")\n"
                "    public Account get(@PathVariable Long id) { return null; }\n"
                "    @PostMapping\n"
                "    public Account create(@RequestBody Account a) { return a; }\n"
                "    @RequestMapping(value = \"/{id}/close\", method = RequestMethod.POST)\n"
                "    public void close(@PathVariable Long id) {}\n"
                "    @DeleteMapping(path = {\"/{id}\", \"/legacy/{id:\\\\d+}\"})\n"
                "    public void del(@PathVariable Long id) {}\n"
                "}\n"
            ),
            "src/main/java/Paths.java": 'class Paths { static final String BASE = "/api"; }\n',
        },
    )
    assert _triples(routes) == {
        ("GET", "/api/accounts/{id}", ("@PreAuthorize(\"hasRole('USER')\")",)),
        ("POST", "/api/accounts", ()),
        ("POST", "/api/accounts/{id}/close", ()),
        ("DELETE", "/api/accounts/{id}", ()),
        ("DELETE", "/api/accounts/legacy/{id}", ()),
    }


def test_should_resolve_gin_groups_and_middleware_when_routes_are_nested(tmp_path):
    routes = _extract(
        tmp_path,
        {
            "main.go": (
                'import "github.com/gin-gonic/gin"\n'
                "func main() {\n"
                "  r := gin.Default()\n"
                '  r.GET("/ping", ping)\n'
                '  api := r.Group("/api/v1")\n'
                "  api.Use(AuthRequired())\n"
                '  users := api.Group("/users")\n'
                '  users.GET("/:id", getUser)\n'
                '  users.POST("", createUser)\n'
                '  admin := api.Group("/admin", RequireAdmin())\n'
                '  admin.DELETE("/:id", deleteUser)\n'
                "}\n"
            )
        },
    )
    assert _triples(routes) == {
        ("GET", "/ping", ()),
        ("GET", "/api/v1/users/{id}", ("AuthRequired",)),
        ("POST", "/api/v1/users", ("AuthRequired",)),
        ("DELETE", "/api/v1/admin/{id}", ("AuthRequired", "RequireAdmin")),
    }


def test_should_read_trailing_middleware_when_echo_routes_are_grouped(tmp_path):
    routes = _extract(
        tmp_path,
        {
            "main.go": (
                'import "github.com/labstack/echo/v4"\n'
                "func main() {\n"
                "  e := echo.New()\n"
                '  e.GET("/health", health)\n'
                '  g := e.Group("/admin", middleware.JWT([]byte("k")))\n'
                '  g.GET("/users/:id", getUser, requireRole)\n'
                "}\n"
            )
        },
    )
    assert _triples(routes) == {
        ("GET", "/health", ()),
        ("GET", "/admin/users/{id}", ("middleware.JWT", "requireRole")),
    }
    assert {r.framework for r in routes} == {"echo"}


def test_should_expand_resources_namespaces_and_members_when_rails_routes_are_parsed(tmp_path):
    routes = _extract(
        tmp_path,
        {
            "config/routes.rb": (
                "Rails.application.routes.draw do\n"
                "  root 'home#index'\n"
                "  get 'about', to: 'pages#about'\n"
                "  resources :users, only: [:index, :show] do\n"
                "    resources :posts, only: [:index]\n"
                "    member do\n"
                "      post :ban\n"
                "    end\n"
                "  end\n"
                "  namespace :admin do\n"
                "    resources :reports, except: [:destroy, :edit, :new]\n"
                "    authenticate :user do\n"
                "      get 'dashboard' => 'admin#dash'\n"
                "    end\n"
                "  end\n"
                "  resource :profile, only: [:show, :update]\n"
                "  match 'sync', to: 'x#y', via: [:get, :post]\n"
                "  # get 'commented', to: 'x#y'\n"
                "end\n"
            )
        },
    )
    assert _triples(routes) == {
        ("GET", "/", ()),
        ("GET", "/about", ()),
        ("GET", "/users", ()),
        ("GET", "/users/{id}", ()),
        ("GET", "/users/{user_id}/posts", ()),
        ("POST", "/users/{id}/ban", ()),
        ("GET", "/admin/reports", ()),
        ("POST", "/admin/reports", ()),
        ("GET", "/admin/reports/{id}", ()),
        ("PATCH", "/admin/reports/{id}", ()),
        ("PUT", "/admin/reports/{id}", ()),
        ("GET", "/admin/dashboard", ("authenticate(:user)",)),
        ("GET", "/profile", ()),
        ("PATCH", "/profile", ()),
        ("PUT", "/profile", ()),
        ("GET", "/sync", ()),
        ("POST", "/sync", ()),
    }


def test_should_derive_routes_from_paths_when_nextjs_and_sveltekit_use_file_routing(tmp_path):
    routes = _extract(
        tmp_path,
        {
            "pages/api/users/[id].ts": (
                "export default async function handler(req, res) {\n"
                "  const s = await getServerSession(req, res);\n"
                "  if (req.method === 'DELETE') { return res.end(); }\n"
                "}\n"
            ),
            "pages/api/health.ts": "export default function handler(req, res) { res.end('ok'); }\n",
            "pages/api/index.ts": "export default function handler(req, res) { res.end('ok'); }\n",
            "src/app/(shop)/api/orders/[orderId]/route.ts": (
                "export async function GET() {}\nexport const POST = async () => {};\n"
            ),
            "src/routes/api/posts/[slug=word]/+server.ts": (
                "export const GET = () => {};\nexport function DELETE() {}\n"
            ),
            "src/routes/api/files/[...path]/+server.js": "export const GET = () => {};\n",
        },
    )
    assert _triples(routes) == {
        ("DELETE", "/api/users/{id}", ("getServerSession",)),
        ("ANY", "/api/health", ()),
        ("ANY", "/api", ()),
        ("GET", "/api/orders/{orderId}", ()),
        ("POST", "/api/orders/{orderId}", ()),
        ("GET", "/api/posts/{slug}", ()),
        ("DELETE", "/api/posts/{slug}", ()),
        ("GET", "/api/files/{path}", ()),
    }
    assert {r.framework for r in routes} == {"nextjs", "sveltekit"}


def test_should_skip_vendored_and_test_directories_when_walking_repo(tmp_path):
    routes = _extract(
        tmp_path,
        {
            "app.js": "const app = require('express')();\napp.get('/real', h);\n",
            "node_modules/lib/index.js": "const app = require('express')();\napp.get('/vendored', h);\n",
            "test/helper.js": "const app = require('express')();\napp.get('/in-test', h);\n",
            "src/thing.test.js": "const app = require('express')();\napp.get('/spec-file', h);\n",
            "venv/lib/x.py": "from flask import Flask\napp = Flask(__name__)\n@app.route('/venv')\ndef f(): ...\n",
        },
    )
    assert [r.template for r in routes] == ["/real"]


def test_should_replace_every_param_with_id_when_probing_template():
    assert probe_template("/users/{uid}/posts/{post_id}") == "/users/{id}/posts/{id}"
    assert probe_template("/static") == "/static"


def test_should_return_only_routes_in_changed_files_when_filtering(tmp_path):
    routes = _extract(
        tmp_path,
        {
            "a.js": "const app = require('express')();\napp.get('/a', h);\n",
            "b.js": "const app = require('express')();\napp.get('/b', h);\n",
        },
    )
    hit = routes_for_files(routes, ["./b.js", "README.md"])
    assert [r.template for r in hit] == ["/b"]
    assert routes_for_files(routes, []) == []


# Ground truth, counted by hand from the source (not by running the extractor).
#
# Juice Shop: every distinct (method, path) registered with app.get/post/put/delete/patch
# or app.route('/p').get()/.put()/.delete() in server.ts, plus the router mounted at
# /dataerasure (routes/dataErasure.ts: GET + POST). app.use(...) is middleware and is not
# counted; finale-generated CRUD and commented-out lines are excluded. Tally for server.ts:
# 2 (security.txt array path) + 4 (upload routes) + 40 (/api/*) + 4 (/rest/2fa/*)
# + 59 (/rest/*, /b2b, easter eggs, /redirect, /profile, /snippets, /metrics) = 109,
# plus 2 for /dataerasure = 111. Method: `grep -nE "^\s*app\.(get|post|put|delete|patch|route)\("`,
# then repeated (method, path) pairs merged by eye (e.g. 3x POST /api/Feedbacks).
JUICE_SHOP_ROUTE_COUNT = 111

# NodeGoat: app/routes/index.js registers 18 distinct (method, path) pairs
# (/, /login x2, /signup x2, /logout, /dashboard, /profile x2, /contributions x2,
# /benefits x2, /allocations/:userId, /memos x2, /learn, /research). The tutorial router is
# mounted at /tutorial: GET / plus a loop over 12 page names (a1..a10, redos, ssrf) = 13.
# The commented-out benefits lines are not counted. 18 + 13 = 31.
NODEGOAT_ROUTE_COUNT = 31


def _unique_endpoints(routes: list[Route]) -> int:
    return len({(r.method, r.template) for r in routes})


@pytest.mark.skipif(not (DATASETS / "juice_shop").is_dir(), reason="juice_shop dataset not fetched")
def test_should_match_ground_truth_within_five_percent_when_scanning_juice_shop():
    count = _unique_endpoints(extract_routes(str(DATASETS / "juice_shop")))
    assert abs(count - JUICE_SHOP_ROUTE_COUNT) <= JUICE_SHOP_ROUTE_COUNT * 0.05, count


@pytest.mark.skipif(not (DATASETS / "nodegoat").is_dir(), reason="nodegoat dataset not fetched")
def test_should_match_ground_truth_within_five_percent_when_scanning_nodegoat():
    count = _unique_endpoints(extract_routes(str(DATASETS / "nodegoat")))
    assert abs(count - NODEGOAT_ROUTE_COUNT) <= NODEGOAT_ROUTE_COUNT * 0.05, count
