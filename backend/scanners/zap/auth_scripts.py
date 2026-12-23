"""Scripts ZAP runs to sign in (Nashorn). Written into the job directory, never elsewhere."""

OAUTH_CC_SCRIPT = """\
// fortknoxx-oauth-cc.js
// OAuth 2.0 client_credentials grant. Caches the access token and
// refreshes on 401 responses. Lives in the script engine, never on disk.
var cachedToken = null;
function sendingRequest(msg, initiator, helper) {
    if (cachedToken === null) cachedToken = fetchToken(helper);
    if (cachedToken !== null) {
        msg.getRequestHeader().setHeader("Authorization", "Bearer " + cachedToken);
    }
}
function responseReceived(msg, initiator, helper) {
    if (msg.getResponseHeader().getStatusCode() == 401) cachedToken = null;
}
function fetchToken(helper) {
    var ext = org.zaproxy.zap.extension.users.ExtensionUserManagement;
    var users = control.getExtensionLoader().getExtension(ext.NAME).getContextUserAuthManager(1);
    var creds = users.getUsers().get(0).getAuthenticationCredentials().getCredentials();
    var url = new java.net.URL(creds["tokenEndpoint"]);
    var conn = url.openConnection();
    conn.setRequestMethod("POST");
    conn.setDoOutput(true);
    conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
    var body = "grant_type=client_credentials"
        + "&client_id=" + java.net.URLEncoder.encode(creds["clientId"], "UTF-8")
        + "&client_secret=" + java.net.URLEncoder.encode(creds["clientSecret"], "UTF-8");
    if (creds["scope"]) body += "&scope=" + java.net.URLEncoder.encode(creds["scope"], "UTF-8");
    var os = conn.getOutputStream(); os.write(body.getBytes("UTF-8")); os.close();
    var stream = conn.getInputStream();
    var br = new java.io.BufferedReader(new java.io.InputStreamReader(stream));
    var line, sb = new java.lang.StringBuilder();
    while ((line = br.readLine()) !== null) sb.append(line);
    var json = JSON.parse(sb.toString());
    return json.access_token || null;
}
"""
