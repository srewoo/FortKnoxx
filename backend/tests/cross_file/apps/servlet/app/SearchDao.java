package app;

import org.springframework.jdbc.core.JdbcTemplate;

public class SearchDao {
    private JdbcTemplate jdbcTemplate;

    public Object search(String term) {
        return jdbcTemplate.queryForList("SELECT * FROM items WHERE title LIKE '%" + term + "%'"); // VULN:CWE-89
    }

    public Object count(long id) {
        return jdbcTemplate.queryForList("SELECT count(*) FROM items WHERE owner = " + id);
    }
}
