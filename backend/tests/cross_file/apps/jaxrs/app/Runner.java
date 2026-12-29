package app;

import java.io.FileInputStream;

public class Runner {
    public void run(String command) throws Exception {
        new ProcessBuilder("sh", "-c", command).start(); // VULN:CWE-78
    }

    public String log(String name) throws Exception {
        return new String(new FileInputStream("/var/log/" + name).readAllBytes()); // VULN:CWE-22
    }
}
