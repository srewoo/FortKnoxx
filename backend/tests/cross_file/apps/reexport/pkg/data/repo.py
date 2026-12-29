def by_name(name, cursor):
    cursor.execute("SELECT * FROM users WHERE name = '%s'" % name)  # VULN:CWE-89
