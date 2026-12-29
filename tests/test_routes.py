"""Reading addresses and value names out of source code."""

import io
import tarfile

from ruleproof import appcode, hints


def write(tmp_path, files):
    for name, text in files.items():
        f = tmp_path / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text, encoding="utf-8")
    return {(r[0], r[1]): r for r in hints.read(tmp_path)["routes"]}


def test_express_mount_in_another_file(tmp_path):
    got = write(tmp_path, {
        "src/app.js": "import * as bank from './bank/routes.js';\napp.use('/bank', bank.handlers);\n",
        "src/bank/routes.js": "const app = express();\napp.post('/accounts', async (req, res) => { const { id, since } = req.body; if (since === 'week') fetch(id) });\n"})
    r = got["POST", "/bank/accounts"]
    assert r[2] == ["id", "since"] and r[5] and r[6] == {"since": "week"}


def test_flask_name_inside_the_address(tmp_path):
    got = write(tmp_path, {
        "app/routes.py": "@app.route(f'/{Endpoint.window}')\ndef window():\n    u = request.args.get('location')\n    return requests.get(u)\n",
        "app/names.py": "class Endpoint:\n    window = 'window'\n"})
    assert got["GET", "/window"][4] == ["location"]


def test_django_router_and_serializer(tmp_path):
    got = write(tmp_path, {
        "site/urls.py": "router.register(r'day', views.DayViewSet)\nurlpatterns = [path('api/v2/', include(router.urls)), path('shop/', include('shop.urls'))]\n",
        "site/views.py": "class DayViewSet(ModelViewSet):\n    serializer_class = DaySerializer\n\nclass DaySerializer(X):\n    class Meta:\n        fields = ('id', 'routine', 'order')\n",
        "shop/urls.py": "urlpatterns = [path('item/<int:pk>/', views.item)]\n",
        "shop/views.py": "def item(request, pk):\n    return request.GET.get('lang')\n"})
    assert got["POST", "/api/v2/day/"][2] == ["routine", "order"]
    assert got["GET", "/shop/item/{pk}/"][4] == ["lang"]


def test_php_file_laravel_and_symfony(tmp_path):
    got = write(tmp_path, {
        "www/index.php": "<?php include($_GET['target']);",
        "www/lib/Thing.php": "<?php\nclass Thing { function a() { return $_GET['x']; } }\n" + "// long\n" * 40,
        "routes/api.php": "<?php Route::prefix('v1')->group(function () { Route::get('/users/{id}', [UserController::class, 'show']); });",
        "src/Controller/A.php": "<?php\n#[Route('/admin')]\nclass A {\n #[Route('/log', methods: ['POST'])]\n function log($request) { $request->request->get('line'); }\n}\n"})
    assert got["GET", "/index.php"][4] == ["target"] and got["GET", "/index.php"][5]
    assert ("GET", "/lib/Thing.php") not in got
    assert ("GET", "/api/v1/users/{id}") in got
    assert got["POST", "/admin/log"][2] == ["line"]


def test_fastapi_prefixes_and_nest(tmp_path):
    got = write(tmp_path, {
        "app/main.py": "from app import users\napp.include_router(users.router, prefix='/api')\n",
        "app/users.py": "router = APIRouter(prefix='/users')\n@router.get('/{user_id}')\ndef one(user_id): ...\n",
        "dist/cat.controller.js": "__decorate([ (0, common_1.Get)('one'), x], CatController.prototype);\nCatController = __decorate([(0, common_1.Controller)('cats')], CatController);\n"})
    assert ("GET", "/api/users/{user_id}") in got


def test_go_texts_side_by_side():
    data = b"junk\x00/api/public/share/api/public/dl\x00/usr/share/zoneinfo\x00/api/items/:id/files\x00"
    assert appcode.go_routes(data) == ["/api/public/share", "/api/public/dl", "/api/items/:id/files"]


def test_only_the_programs_own_code_leaves_the_image(tmp_path):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for name in ("app/server.js", "app/node_modules/express/index.js", "usr/lib/python3/os.py", "../../etc/evil.py",
                     "usr/local/lib/node_modules/tool/run.js", "home/x/photo.png"):
            info = tarfile.TarInfo(name)
            info.size = 4
            tar.addfile(info, io.BytesIO(b"code"))
        link = tarfile.TarInfo("app/link.js")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        tar.addfile(link)
    raw.seek(0)
    to = tmp_path / "in"
    to.mkdir()
    assert appcode.unpack(raw, to, {"tool"}) == 2
    assert sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file()) == [
        "in/app/server.js", "in/usr/local/lib/node_modules/tool/run.js"]


def test_a_servlet_and_its_values():
    text = lambda s: b"\x01" + len(s).to_bytes(2, "big") + s.encode()
    parts = [text("javax/servlet/http/HttpServlet;"), text("getParameter"), text("text"), b"\x08\x00\x03", text("doPost")]
    data = b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + (len(parts) + 1).to_bytes(2, "big") + b"".join(parts)
    java = appcode.Java(set())
    java.take("WEB-INF/classes/a/B.class", data)
    java.web_xml("<servlet><servlet-name>b</servlet-name><servlet-class>a.B</servlet-class></servlet>"
                 "<servlet-mapping><servlet-name>b</servlet-name><url-pattern>/form/*</url-pattern></servlet-mapping>")
    assert java.routes() == [["GET", "/form/*", ["text"]], ["POST", "/form/*", ["text"]]]
