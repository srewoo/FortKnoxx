package app;

public interface UserService {
    String find(String name) throws Exception;

    void ping(String host) throws Exception;

    String report(String file);

    Object fetch(String url) throws Exception;

    Object evaluate(String filter);

    String findSafe(String id) throws Exception;

    void pingSafe(String count) throws Exception;

    String reportSafe(String file);
}
