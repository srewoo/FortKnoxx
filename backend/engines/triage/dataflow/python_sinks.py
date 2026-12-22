"""Python sinks per vulnerability family, and the call shapes that make them safe."""

from __future__ import annotations

# --- sinks ------------------------------------------------------------------
# family -> exact dotted callee names (module-qualified and bare spellings).
SINK_NAMES: dict[str, frozenset[str]] = {
    "injection.sql": frozenset(
        {
            "text",
            "sqlalchemy.text",
            "RawSQL",
            "pd.read_sql",
            "pandas.read_sql",
            "pd.read_sql_query",
            "pandas.read_sql_query",
        }
    ),
    "injection.command": frozenset(
        {
            "os.system",
            "os.popen",
            "os.popen2",
            "os.popen3",
            "commands.getoutput",
            "commands.getstatusoutput",
            "popen2.popen2",
            "pty.spawn",
            "subprocess.getoutput",
            "subprocess.getstatusoutput",
            "asyncio.create_subprocess_shell",
            "asyncio.create_subprocess_exec",
        }
    ),
    "injection.code": frozenset(
        {
            "eval",
            "exec",
            "compile",
            "__import__",
            "importlib.import_module",
            "builtins.eval",
            "builtins.exec",
            "ast.literal_eval",
            "literal_eval",
        }
    ),
    "injection.template": frozenset(
        {
            "render_template_string",
            "flask.render_template_string",
            "Template",
            "jinja2.Template",
            "mako.template.Template",
            "django.template.Template",
            "eval",
            "exec",
            "ast.literal_eval",
            "literal_eval",
        }
    ),
    "path_traversal": frozenset(
        {
            "open",
            "io.open",
            "codecs.open",
            "gzip.open",
            "bz2.open",
            "lzma.open",
            "tarfile.open",
            "zipfile.ZipFile",
            "os.open",
            "os.remove",
            "os.unlink",
            "os.rmdir",
            "os.removedirs",
            "os.mkdir",
            "os.makedirs",
            "os.rename",
            "os.replace",
            "os.listdir",
            "os.scandir",
            "os.walk",
            "os.stat",
            "os.chmod",
            "os.chown",
            "os.readlink",
            "os.symlink",
            "os.link",
            "os.truncate",
            "shutil.copy",
            "shutil.copy2",
            "shutil.copyfile",
            "shutil.copytree",
            "shutil.move",
            "shutil.rmtree",
            "send_file",
            "flask.send_file",
            "FileResponse",
            "send_from_directory",
            "flask.send_from_directory",
            "Path",
            "pathlib.Path",
            "PurePath",
        }
    ),
    "ssrf": frozenset(
        {
            "urlopen",
            "urllib.urlopen",
            "urllib.request.urlopen",
            "urlretrieve",
            "urllib.request.urlretrieve",
            "urllib.request.Request",
            "http.client.HTTPConnection",
            "http.client.HTTPSConnection",
            "requests.get",
            "requests.post",
            "requests.put",
            "requests.delete",
            "requests.head",
            "requests.patch",
            "requests.options",
            "requests.request",
            "httpx.get",
            "httpx.post",
            "httpx.put",
            "httpx.delete",
            "httpx.head",
            "httpx.patch",
            "httpx.options",
            "httpx.request",
            "httpx.stream",
        }
    ),
    "deserialization": frozenset(
        {
            "pickle.loads",
            "pickle.load",
            "cPickle.loads",
            "cPickle.load",
            "_pickle.loads",
            "_pickle.load",
            "dill.loads",
            "dill.load",
            "marshal.loads",
            "marshal.load",
            "shelve.open",
            "jsonpickle.decode",
            "yaml.load",
            "yaml.load_all",
            "yaml.unsafe_load",
            "yaml.full_load",
            "yaml.safe_load",
            "yaml.safe_load_all",
            "torch.load",
            "joblib.load",
            "pandas.read_pickle",
            "pd.read_pickle",
            "numpy.load",
            "np.load",
        }
    ),
    "xss": frozenset(
        {
            "Markup",
            "markupsafe.Markup",
            "flask.Markup",
            "mark_safe",
            "django.utils.safestring.mark_safe",
            "HttpResponse",
            "django.http.HttpResponse",
            "make_response",
            "flask.make_response",
            "Response",
            "flask.Response",
            "HTMLResponse",
            "render_template_string",
            "flask.render_template_string",
        }
    ),
    "open_redirect": frozenset(
        {
            "redirect",
            "flask.redirect",
            "django.shortcuts.redirect",
            "HttpResponseRedirect",
            "HttpResponsePermanentRedirect",
            "RedirectResponse",
            "fastapi.responses.RedirectResponse",
        }
    ),
}
# Method names that are sinks whatever the receiver (cursor.execute, Model.objects.raw ...).
SINK_METHODS: dict[str, frozenset[str]] = {
    "injection.sql": frozenset({"execute", "executemany", "executescript", "raw", "exec_driver_sql"}),
    "injection.template": frozenset({"from_string"}),
    "ssrf": frozenset({"get", "post", "put", "delete", "head", "patch", "request", "urlopen"}),
}
# SSRF methods only count on HTTP-client-looking receivers (``dict.get`` is not a sink).
HTTP_RECEIVERS = frozenset(
    {"session", "client", "sess", "http", "async_client", "requests", "httpx", "s", "api"}
)
# Keyword spellings of the sink's dangerous argument, per family.
SINK_KEYWORDS: dict[str, tuple[str, ...]] = {
    "injection.sql": ("query", "sql", "statement", "operation"),
    "ssrf": ("url",),
    "open_redirect": ("location", "url", "to", "redirect_to"),
    "deserialization": ("stream", "data", "s"),
}
SAFE_YAML_LOADERS = frozenset(
    {
        "SafeLoader",
        "yaml.SafeLoader",
        "CSafeLoader",
        "yaml.CSafeLoader",
        "BaseLoader",
        "yaml.BaseLoader",
    }
)
SAFE_DESERIALIZERS = frozenset({"yaml.safe_load", "yaml.safe_load_all"})
# Sinks that are safe by construction for the family (always CLEAN when seen).
ALWAYS_SAFE = {
    "injection.code": frozenset({"ast.literal_eval", "literal_eval"}),
    "injection.template": frozenset({"ast.literal_eval", "literal_eval"}),
}
# Names whose use anywhere in a function body defeats static reasoning about its locals.
