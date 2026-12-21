"""Pattern tables and the line scanner that turns handler source into policy signals."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .model import CodeSpan, Evidence

_I = re.IGNORECASE

AUTH = re.compile(
    r"login_required|permission_required|user_passes_test|jwt_required|token_required|auth_required|"
    r"requires?_auth|authenticated_only|LoginRequiredMixin|PermissionRequiredMixin|"
    r"permission_classes\s*=.*(?:IsAuthenticated|IsAdminUser|DjangoModel|Permission)|"
    r"authentication_classes\s*=\s*\[\s*\w|"
    r"Depends\(\s*(?:get_current\w*|require\w*|auth\w*|verify\w*|oauth2_scheme|\w*current_user\w*)|"
    r"\bSecurity\(|HTTPBearer|OAuth2PasswordBearer|@PreAuthorize|@PostAuthorize|@Secured|@RolesAllowed|"
    r"@UseGuards|@Auth\(|@Roles\(|@ApiBearerAuth|@Authenticated|@AuthenticationPrincipal|"
    r"authenticate_\w+!|before_action\s+:(?:authenticate|require_login|logged_in|require_user)|"
    r"load_and_authorize_resource|authorize_resource|\.isAuthenticated\(|is_authenticated|"
    r"ensureLoggedIn|passport\.authenticate|verifyToken|jwt\.verify|jwtVerify|"
    r"\breq\.user\b|\breq\.session\.(?:user|userId|userid)\b(?!\s*=[^=])|get_jwt_identity|current_user\b|"
    r"\bis(?:Authorized|Authenticated|LoggedIn)\w*|requireLogin|requireAuth\w*|ensureAuth\w*|checkAuth\w*|"
    r"authMiddleware|verifyJwt|jwtCheck|expressJwt",
    _I,
)
PUBLIC = re.compile(
    r"@PermitAll|permitAll\(\)|@Public\(|AllowAny|skip_before_action\s+:authenticate|skip_authorization|"
    r"@AllowAnonymous|permission_classes\s*=\s*\[\s*\]|@no_auth|@public\b|@anonymous_ok",
    _I,
)
ROLE_CALL = re.compile(
    r"(?:hasAnyRole|hasRole|hasAnyAuthority|hasAuthority|@RolesAllowed|@Secured|@Roles|roles_required|"
    r"roles_accepted|has_role|require_role|requireRole|authorize_roles|hasPermission)\s*\(([^)]*)\)",
    _I,
)
PERM_REQUIRED = re.compile(r"permission_required\(\s*['\"]([^'\"]+)", _I)
ADMIN_WORDS = re.compile(
    r"@admin_required|(?<![\w.])isAdmin\w*(?!\s*:)|\bIsAdminUser\b|admin_?only|require_?admin|authorize_admin|"
    r"admin_required|\bsuperuser_required|\bstaff_member_required|"
    r"@user_passes_test\([^)]*(?:is_staff|is_superuser|admin)|"
    r"(?:!\s*|\bnot\s+)[\w.?]*\b(?:isAdmin|is_admin|is_staff|is_superuser)\b",
    _I,
)
ROLE_COMPARE = re.compile(r"\brole\w*\s*(?:===?|==|!==?|!=)\s*['\"](\w+)['\"]", _I)
STR_ARG = re.compile(r"['\"]([\w:.\- ]+)['\"]")
OWNER = (
    r"[\w.]*(?:user|owner|author|account|tenant|customer|creator|created_?by|member)_?(?:id)?|[\w.]*uid"
)
SESSION_USER = re.compile(
    r"request\.user|current_user|\bg\.user|req\.user|req\.session\b|\bsession\[|session\.get|\bctx\.user|"
    r"ctx\.state\.user|\bprincipal\b|authentication\.|authenticatedUsers?\b|currentUser|\bauth\.user|"
    r"get_jwt_identity|get_current_user|c\.get(?:string)?\(\"user|claims\[|token\.sub",
    _I,
)
COLLECTION = re.compile(r"(?:request\.user|current_user|req\.user|g\.user)\.(\w+s)\b", _I)
_NOT_COLLECTIONS = frozenset({"roles", "permissions", "groups", "claims", "scopes", "is_authenticated", "settings"})
_ALIAS = re.compile(r"^\s*(?:const|let|var|val)?\s*(?:\{\s*([\w\s,]+?)\s*\}|(\w+))\s*(?:(?::[\w<>\[\]| ]+)|:)?=(?!=)\s*(.*)$")
_SQL_OWNER = re.compile(
    r"(?:\b(?:WHERE|AND)\s+|\bwhere\(\s*[\"'`][^\"'`]*?\b)[\w.\"`]*(?:user|owner|account|tenant|customer)\w*\s*=\s*"
    r"(?:\?|%s|:\w+|\$\d|@\w+)",
    _I,
)
_FINDER = re.compile(r"(?:findBy|get|load|fetch)\w*(?:User|Owner|Account|Tenant|Customer)\w*\(", _I)
AUTHZ_CALL = re.compile(
    r"(?<![.\w])authorize!?\s+[@:\w]|(?<![.\w])authorize\(\s*@|\bcan\?|\bpolicy\(|policy_scope|check_object_permissions|has_object_permission|"
    r"\bis_?owner\b|\bcheck_?ownership\b|\bverify_?owner\w*|\bassert_?owner\w*|@PostAuthorize|"
    r"#\w+\s*==\s*authentication|\bauthorizeResource\b",
    _I,
)


@dataclass
class Signals:
    auth: list[Evidence] = field(default_factory=list)
    public: list[Evidence] = field(default_factory=list)
    roles: dict[str, Evidence] = field(default_factory=dict)
    ownership: list[Evidence] = field(default_factory=list)


def _role_values(args: str) -> list[str]:
    vals = [re.sub(r"^role_", "", v.strip().lower()) for v in STR_ARG.findall(args)]
    return [v for v in vals if v]


def _clip(raw: str) -> str:
    return re.sub(r"\s+", " ", raw).strip()[:160]


def _line_roles(line: str) -> list[str]:
    roles: list[str] = []
    for m in ROLE_CALL.finditer(line):
        roles.extend(_role_values(m.group(1)))
    roles.extend(m.group(1).lower() for m in PERM_REQUIRED.finditer(line))
    roles.extend(m.group(1).lower() for m in ROLE_COMPARE.finditer(line))
    for m in ADMIN_WORDS.finditer(line):
        word = m.group(0).lower()
        roles.append("superuser" if "superuser" in word else "staff" if "staff" in word else "admin")
    return roles


_DEPENDS_PARAM = re.compile(r"(\w+)\s*(?::[^=,)]*)?=\s*Depends\(\s*(?:get_current\w*|\w*current_user\w*|\w*auth\w*)", re.I)
_DESTRUCTURE = re.compile(r"(?:const|let|var)\s*\{([^}]*)\}\s*=\s*([^;\n]*)")


def _session_regex(lines: list[str]) -> re.Pattern[str]:
    """SESSION_USER plus local aliases (``const user = security.authenticatedUsers.from(req)``)."""
    names: set[str] = set()
    for m in _DESTRUCTURE.finditer("\n".join(lines)):
        if SESSION_USER.search(m.group(2)):
            names.update(n.split(":")[-1].strip() for n in m.group(1).split(",") if len(n.strip()) > 1)
    names.update(m.group(1) for m in _DEPENDS_PARAM.finditer("\n".join(lines)))
    for line in lines:
        m = _ALIAS.match(line)
        if m and SESSION_USER.search(m.group(3)) and "==" not in m.group(3):
            found = [n.strip() for n in (m.group(1) or m.group(2)).split(",")]
            names.update(n.split(":")[-1].strip() for n in found if len(n) > 1 and n not in {"req", "request"})
    extra = "|".join(rf"\b{re.escape(n)}\b" for n in sorted(names))
    return re.compile(f"{SESSION_USER.pattern}|{extra}" if extra else SESSION_USER.pattern, _I)


def _owned(lines: list[str], i: int, sess: re.Pattern[str]) -> bool:
    line = lines[i]
    if AUTHZ_CALL.search(line):
        return True
    if any(m.group(1).lower() not in _NOT_COLLECTIONS for m in COLLECTION.finditer(line)):
        return True
    two = line + " " + (lines[i + 1] if i + 1 < len(lines) else "")
    s = sess.pattern
    bind = re.compile(rf"(?:{OWNER})\s*(?:===?|!==?|=>|:|=|\bis(?:\s+not)?\b)\s*\(?\s*(?:{s})", _I)
    cmp_ = re.compile(rf"(?:{s})[\w.\[\]'\"?!()]*\s*(?:===?|!==?|\bis(?:\s+not)?\b)\s*[\w.\[\]'\"?()]*(?:{OWNER})\b", _I)
    declaration = re.match(r"\s*(?:(?:const|let|var|val)\b|[\w.]+ = )", line) and not re.search(r"[({]", line)
    if (not declaration and bind.search(two)) or cmp_.search(two):
        return True
    window = " ".join(lines[max(0, i - 2) : i + 4])
    if _SQL_OWNER.search(line) and sess.search(window):
        return True
    return bool(_FINDER.search(line) and sess.search(line))


def scan_span(span: CodeSpan, sig: Signals) -> None:
    lines = span.text.split("\n")
    sess = _session_regex(lines)
    raws = span.raw.split("\n")
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        n = span.start_line + i
        snippet = _clip(raws[i] if i < len(raws) else line)
        if PUBLIC.search(line):
            sig.public.append(Evidence(span.file, n, snippet, "public"))
        if AUTH.search(line):
            sig.auth.append(Evidence(span.file, n, snippet, "guard"))
        for role in _line_roles(line):
            sig.roles.setdefault(role, Evidence(span.file, n, snippet, "role"))
        if _owned(lines, i, sess):
            sig.ownership.append(Evidence(span.file, n, snippet, "ownership"))
