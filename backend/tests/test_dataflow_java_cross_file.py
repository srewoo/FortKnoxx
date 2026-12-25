"""Injections fed by inherited, imported and utility methods of other files are never hidden."""

from __future__ import annotations

from pathlib import Path

from engines.triage.dataflow_gate import apply_dataflow_verification

DAO = """package app;
import java.sql.*;
import static app.RequestUtils.sortParam;
import com.acme.web.WebContext;
public class Dao extends BaseController {
    private JdbcTemplate jdbc;
    public void list() throws Exception {
        Statement st = Db.getConnection().createStatement();
        st.executeQuery("select * from t order by " + currentSort());
        st.executeQuery("select * from t order by " + sortParam());
        st.executeQuery("select * from t order by " + RequestUtils.sortParam());
        jdbc.queryForList("select * from t order by " + WebContext.param("sort"));
    }
}
"""
BASE = """package app;
public class BaseController {
    protected javax.servlet.http.HttpServletRequest request;
    protected String currentSort() { return request.getParameter("sort"); }
}
"""
UTILS = """package app;
public class RequestUtils {
    public static String sortParam() { return Context.current().getRequest().getParameter("sort"); }
}
"""


def test_should_not_suppress_cross_file_injections(tmp_path: Path) -> None:
    for name, source in {"Dao": DAO, "BaseController": BASE, "RequestUtils": UTILS}.items():
        (tmp_path / f"{name}.java").write_text(source)
    findings = [
        {"file_path": "Dao.java", "line_start": i, "cwe": "CWE-89"}
        for i, text in enumerate(DAO.splitlines(), 1)
        if "executeQuery" in text or "queryForList" in text
    ]
    kept, suppressed, _ = apply_dataflow_verification(findings, str(tmp_path))
    assert (len(kept), suppressed) == (4, [])
