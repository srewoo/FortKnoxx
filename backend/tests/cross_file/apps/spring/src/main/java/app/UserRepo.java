package app;

import java.io.File;
import java.net.URL;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.Statement;
import org.springframework.expression.spel.standard.SpelExpressionParser;

public class UserRepo {
    private Connection connection;

    public String byName(String name) throws Exception {
        String sql = "SELECT * FROM users WHERE name = '" + name + "'";
        Statement statement = connection.createStatement();
        return statement.executeQuery(sql).getString(1); // VULN:CWE-89
    }

    public String bySafeName(String name) throws Exception {
        PreparedStatement statement = connection.prepareStatement("SELECT * FROM users WHERE name = ?");
        statement.setString(1, name);
        return statement.executeQuery().getString(1);
    }

    public void ping(String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host); // VULN:CWE-78
    }

    public void pingCount(int count) throws Exception {
        Runtime.getRuntime().exec("ping -c " + count + " localhost");
    }

    public String read(String file) {
        return new File("/srv/reports/" + file).getAbsolutePath(); // VULN:CWE-22
    }

    public Object open(String url) throws Exception {
        return new URL(url).openStream(); // VULN:CWE-918
    }

    public Object expression(String filter) {
        return new SpelExpressionParser().parseExpression(filter).getValue(); // VULN:CWE-94
    }
}
