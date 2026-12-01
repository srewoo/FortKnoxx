// Fixture for `semgrep --test` — every rule needs a hit (ruleid) and a miss (ok).
import java.io.File;
import java.io.PrintWriter;
import java.net.Socket;
import java.sql.Connection;
import java.sql.Statement;
import javax.naming.directory.DirContext;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.xml.xpath.XPath;

public class Fixture {
    public void sqli(HttpServletRequest request, Statement st, Connection c) throws Exception {
        String p = request.getParameter("id");
        // ruleid: fortknoxx-java-sqli
        st.executeQuery("select * from u where id='" + p + "'");
        // ok: fortknoxx-java-sqli
        st.executeQuery("select * from u where id=" + Integer.parseInt(p));
        // ok: fortknoxx-java-sqli
        c.prepareStatement("select * from u where id=?");
    }

    public void cookieSqli(HttpServletRequest request, Statement st) throws Exception {
        String data = request.getCookies()[0].getValue();
        // ruleid: fortknoxx-java-sqli
        st.execute("select * from u where n='" + data + "'");
    }

    public void socketCmdi(Socket socket) throws Exception {
        java.io.BufferedReader r = new java.io.BufferedReader(new java.io.InputStreamReader(socket.getInputStream()));
        String data = r.readLine();
        // ruleid: fortknoxx-java-cmdi
        Runtime.getRuntime().exec("ls " + data);
        // ok: fortknoxx-java-cmdi
        Runtime.getRuntime().exec("ls /tmp");
    }

    public void envIsNotRemote(Statement st) throws Exception {
        String data = System.getenv("ADD");
        // ok: fortknoxx-java-sqli
        st.execute("select * from u where n='" + data + "'");
    }

    public void ldapi(HttpServletRequest request, DirContext ctx) throws Exception {
        String user = request.getParameter("u");
        // ruleid: fortknoxx-java-ldapi
        ctx.search("ou=people", "(uid=" + user + ")", null);
    }

    public void xpathi(HttpServletRequest request, XPath xp) throws Exception {
        String id = request.getHeader("id");
        // ruleid: fortknoxx-java-xpathi
        xp.evaluate("/users/user[@id='" + id + "']", (Object) null);
    }

    public void path(HttpServletRequest request) throws Exception {
        String name = request.getParameter("f");
        // ruleid: fortknoxx-java-path-traversal
        new File("/srv/" + name);
        // ok: fortknoxx-java-path-traversal
        new File("/srv/static.txt");
    }

    public void redirect(HttpServletRequest request, HttpServletResponse response) throws Exception {
        // ruleid: fortknoxx-java-open-redirect
        response.sendRedirect(request.getParameter("next"));
        // ok: fortknoxx-java-open-redirect
        response.sendRedirect("/home");
    }

    public void xss(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String q = request.getQueryString();
        PrintWriter out = response.getWriter();
        // ruleid: fortknoxx-java-xss
        out.println("<p>" + q + "</p>");
        // ok: fortknoxx-java-xss
        out.println("<p>" + org.springframework.web.util.HtmlUtils.htmlEscape(q) + "</p>");
    }
}
