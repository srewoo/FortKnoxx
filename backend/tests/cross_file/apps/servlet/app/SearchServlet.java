package app;

import java.io.IOException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class SearchServlet extends HttpServlet {
    private final SearchDao dao = new SearchDao();

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String term = request.getParameter("q");
        response.getWriter().println(dao.search(term));
        response.getWriter().println(dao.count(Long.parseLong(request.getParameter("id"))));
    }
}
