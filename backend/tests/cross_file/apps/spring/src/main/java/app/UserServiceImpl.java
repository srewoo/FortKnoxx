package app;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class UserServiceImpl implements UserService {
    @Autowired
    private UserRepo userRepo;

    public String find(String name) throws Exception {
        return userRepo.byName(name);
    }

    public void ping(String host) throws Exception {
        userRepo.ping(host);
    }

    public String report(String file) {
        return userRepo.read(file);
    }

    public Object fetch(String url) throws Exception {
        return userRepo.open(url);
    }

    public Object evaluate(String filter) {
        return userRepo.expression(filter);
    }

    public String findSafe(String id) throws Exception {
        return userRepo.bySafeName(id);
    }

    public void pingSafe(String count) throws Exception {
        userRepo.pingCount(Integer.parseInt(count));
    }

    public String reportSafe(String file) {
        return userRepo.read(org.apache.commons.io.FilenameUtils.getName(file));
    }
}
