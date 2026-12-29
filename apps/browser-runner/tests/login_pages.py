"""The pages of the fixture application."""

from __future__ import annotations


def _page(body: str) -> str:
    return f"<!doctype html><html><head><title>app</title></head><body>{body}</body></html>"


def _form(action: str, fields: str) -> str:
    return f'<form method="post" action="{action}">{fields}<button type="submit">Sign in</button></form>'


_EMAIL = '<input type="email" name="email" autocomplete="username">'
_PASSWORD = '<input type="password" name="password">'

# Built by script after load, submitted by fetch, the token kept in localStorage and sent as a header.
_SPA = """<div id="root"></div><script>
setTimeout(() => {
  document.getElementById('root').innerHTML =
    '<form><input type="email" id="e"><input type="password" id="p"><button>Sign in</button></form><p role="alert"></p>';
  document.querySelector('form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const res = await fetch('/api/login', {method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({email: document.getElementById('e').value, password: document.getElementById('p').value})});
    const body = await res.json();
    if (!res.ok) { document.querySelector('[role=alert]').textContent = body.error + ': ' + document.getElementById('p').value; return; }
    localStorage.setItem('auth', JSON.stringify({access: body.token}));
    document.getElementById('root').innerHTML = '<h1>Welcome</h1>';
    await fetch('/api/me', {headers: {Authorization: 'Bearer ' + body.token, 'X-Org-Id': 'org-7'}});
  });
}, 200);
</script>"""

# Token stored but never sent by the page itself: only `token_from` can find it.
_QUIET = _SPA.replace(
    "await fetch('/api/me', {headers: {Authorization: 'Bearer ' + body.token, 'X-Org-Id': 'org-7'}});", ""
)

_TWO_STEP = """<div id="root"><input type="text" id="u" name="who"><button id="next">Next</button></div><script>
document.getElementById('next').onclick = () => {
  const who = document.getElementById('u').value;
  document.getElementById('root').innerHTML = '<form method="post" action="/session">' +
    '<input type="hidden" name="email"><input type="password" name="password"><button id="go">Sign in</button></form>';
  document.querySelector('[name=email]').value = who;
};
</script>"""

_WEBAUTHN = """<button id="key">Sign in with a passkey</button><script>
document.getElementById('key').onclick = () => navigator.credentials.get({publicKey: {challenge: new Uint8Array(8)}});
</script>"""

PAGES = {
    "login": _page(_SPA),
    "quiet-login": _page(_QUIET),
    "cookie-login": _page(_form("/session", _EMAIL + _PASSWORD)),
    "cookie-retry": _page('<div role="alert">Wrong email or password</div>' + _form("/session", _EMAIL + _PASSWORD)),
    "two-step": _page(_TWO_STEP),
    "totp-login": _page(_form("/totp/password", _EMAIL + _PASSWORD)),
    "totp-code": _page(_form("/totp/code", '<input name="code" autocomplete="one-time-code">')),
    "captcha": _page(_form("/session", _EMAIL + _PASSWORD + '<div class="g-recaptcha" style="width:300px;height:70px"></div>')),
    "passkey": _page(_WEBAUTHN),
    "idp/login": _page('<form method="post" action="/idp/session"><input type="hidden" name="back" value="__BACK__">'
                       + _EMAIL + _PASSWORD + "<button>Sign in</button></form>"),
    "dashboard": _page("<h1>Dashboard</h1><a href='/logout'>Sign out</a>"),
    "offsite": _page(_form("__OFFSITE__/session", _EMAIL + _PASSWORD)),
}
