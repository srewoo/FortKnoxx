"""Which module does ``import`` name for a PyPI package? The two often differ.

Sources, best first: metadata of an installed copy inside the checkout, the
table below, and last a guess from the package name. A guess can show that a
package is imported; it is never enough to say that it is not.
"""

from __future__ import annotations

import re
from pathlib import Path

METADATA, TABLE, GUESS = "metadata", "table", "guess"

# Packages whose module name differs from the package name. Add one only after checking the package itself.
_DIFFERENT: dict[str, tuple[str, ...]] = {
    "pyyaml": ("yaml",), "pillow": ("PIL",), "beautifulsoup4": ("bs4",), "scikit-learn": ("sklearn",),
    "opencv-python": ("cv2",), "opencv-python-headless": ("cv2",), "python-dateutil": ("dateutil",),
    "pyjwt": ("jwt",), "python-jose": ("jose",), "attrs": ("attr", "attrs"), "protobuf": ("google.protobuf",),
    "pycryptodome": ("Crypto",), "pycryptodomex": ("Cryptodome",), "python-multipart": ("multipart", "python_multipart"),
    "setuptools": ("setuptools", "pkg_resources"), "dnspython": ("dns",), "pyopenssl": ("OpenSSL",),
    "python-ldap": ("ldap",), "mysqlclient": ("MySQLdb",), "psycopg2-binary": ("psycopg2",), "pyzmq": ("zmq",),
    "djangorestframework": ("rest_framework",), "djangorestframework-simplejwt": ("rest_framework_simplejwt",),
    "websocket-client": ("websocket",), "python-dotenv": ("dotenv",), "pymongo": ("pymongo", "bson", "gridfs"),
    "grpcio": ("grpc",), "ruamel-yaml": ("ruamel.yaml",), "pyserial": ("serial",), "pymysql": ("pymysql",),
    "python-magic": ("magic",), "msgpack-python": ("msgpack",), "gitpython": ("git",), "pynacl": ("nacl",),
    "python-socketio": ("socketio",), "python-engineio": ("engineio",), "flask-cors": ("flask_cors",),
    "markdown2": ("markdown2",), "pyasn1": ("pyasn1",), "ipython": ("IPython",), "pygments": ("pygments",),
    "scikit-image": ("skimage",), "tensorflow-gpu": ("tensorflow",), "tensorflow-cpu": ("tensorflow",),
    "torch": ("torch",), "google-cloud-storage": ("google.cloud.storage",), "google-auth": ("google.auth", "google.oauth2"),
    "google-api-python-client": ("googleapiclient", "apiclient"), "azure-storage-blob": ("azure.storage.blob",),
    "azure-identity": ("azure.identity",), "pyspark": ("pyspark",), "py": ("py",), "ansible-core": ("ansible",),
    "python-keycloak": ("keycloak",), "python-gnupg": ("gnupg",), "pyotp": ("pyotp",), "ecdsa": ("ecdsa",),
    "apache-airflow": ("airflow",), "mlflow": ("mlflow",), "llama-index": ("llama_index",),
    "langchain-community": ("langchain_community",), "langchain-core": ("langchain_core",),
    "zope-interface": ("zope.interface",), "hydra-core": ("hydra",), "antlr4-python3-runtime": ("antlr4",),
    "opentelemetry-api": ("opentelemetry",), "opentelemetry-sdk": ("opentelemetry.sdk",), "google-genai": ("google.genai",),
    "pypdf2": ("PyPDF2",), "argon2-cffi": ("argon2",), "django-treebeard": ("treebeard",), "django-cms": ("cms",),
    "django-sekizai": ("sekizai",), "django-classy-tags": ("classytags",), "grpcio-tools": ("grpc_tools",),
    "unittest-xml-reporting": ("xmlrunner",), "pykmip": ("kmip",), "pastedeploy": ("paste.deploy",), "cython": ("Cython",),
    "python-keystoneclient": ("keystoneclient",), "python-subunit": ("subunit",), "pyenchant": ("enchant",),
    "onnxruntime-gpu": ("onnxruntime",), "openai-whisper": ("whisper",),
}  # fmt: skip
# Well-known packages whose module is the package name (with ``-`` and ``.`` as ``_``).
_SAME = frozenset(
    """requests flask django jinja2 urllib3 numpy pandas sqlalchemy cryptography aiohttp fastapi starlette pydantic
    werkzeug tornado lxml paramiko celery redis boto3 botocore httpx gunicorn uvicorn markdown certifi idna twisted
    scrapy tensorflow transformers mako bottle pyramid ansible waitress zipp wheel pip nltk scipy matplotlib sympy
    gradio streamlit langchain rsa oauthlib httplib2 pyarrow black pytest tqdm click rich httpcore h11 h2 anyio
    websockets sanic falcon hypercorn daphne channels kombu billiard flower dask distributed ray onnx keras
    xmltodict defusedxml bleach nbconvert notebook jupyterlab jupyter_server sentry_sdk joblib mistune docutils
    sphinx babel sqlparse pyramid_debugtoolbar marshmallow authlib itsdangerous markupsafe pyasn1_modules
    aiofiles orjson ujson simplejson toml tomli virtualenv poetry pipenv setuptools_scm openpyxl xlrd reportlab
    salt fabric invoke pexpect ptyprocess psutil docker kubernetes numba llvmlite
    coverage mypy openai networkx six platformdirs watchfiles mcp alembic eventlet cffi pytz packaging jsonschema
    stevedore tenacity cachetools mock anthropic playwright bandit arrow spacy locust sniffio tabulate colorama
    soupsieve asgiref bcrypt libcst pathspec semver filetype librosa tensorboard soundfile diffusers omegaconf
    accelerate peft torchaudio typer uvloop multidict yarl regex freezegun filelock brotli frozenlist aiosignal
    pluggy pycares aiodns trustme einops colorlog voluptuous webob pecan cookiecutter graphviz folium textual
    litellm ollama minio whitenoise distro tldextract lief frida qrcode fastmcp cyclopts jsonref pyperclip inflect
    gdown modelscope deepspeed lightning pypdf pdfplumber markdownify mistletoe trafilatura markitdown prisma
    sounddevice pynput griffe wasabi pydot slixmpp cheroot pycurl tzdata asn1crypto macholib svgutils pdfkit
    iniconfig distlib identify nodeenv uritemplate typing_extensions charset_normalizer importlib_metadata
    importlib_resources async_timeout prompt_toolkit huggingface_hub pydantic_settings oslo_config oslo_log oslo_db
    oslo_utils oslo_policy oslo_messaging oslo_serialization oslo_context oslo_i18n oslo_middleware oslo_service
    oslo_versionedobjects oslo_upgradecheck keystoneauth1 onnxruntime ldap3 bs4 dj_database_url flask_session
    flask_caching flask_babel flask_compress python_on_whales brotlicffi aioredis requests_mock openapi_pydantic
    send2trash js2py pysnmp tooz pbr testtools fixtures webtest keystonemiddleware debtcollector osprofiler
    castellan cotyledon aiohappyeyeballs xformers dirty_equals""".split()
)


def normalise(name: str) -> str:
    """PyPI treats ``-``, ``_`` and ``.`` runs as one separator and ignores case."""
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def installed_modules(root: str) -> dict[str, tuple[str, ...]]:
    """``{package: modules}`` from ``*.dist-info/top_level.txt`` files kept in the checkout."""
    found: dict[str, tuple[str, ...]] = {}
    for number, listing in enumerate(Path(root).glob("**/*.dist-info/top_level.txt")):
        if number >= 2000:
            break
        package = normalise(listing.parent.name.removesuffix(".dist-info").rsplit("-", 1)[0])
        try:
            modules = tuple(m.strip() for m in listing.read_text(encoding="utf-8").splitlines() if m.strip())
        except OSError:
            continue
        if modules:
            found[package] = tuple(m for m in modules if not m.startswith("_")) or modules
    return found


def python_modules(package: str, installed: dict[str, tuple[str, ...]]) -> tuple[tuple[str, ...], str]:
    """``(module names, how we know)`` for a PyPI package."""
    key = normalise(package)
    if key in installed:
        return installed[key], METADATA
    if key in _DIFFERENT:
        return _DIFFERENT[key], TABLE
    module = key.replace("-", "_")
    return (module,), TABLE if module in _SAME or key in _SAME else GUESS
