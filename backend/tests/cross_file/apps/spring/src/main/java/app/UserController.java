package app;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class UserController {
    @Autowired
    private UserService userService;

    @GetMapping("/users")
    public String find(@RequestParam String name) throws Exception {
        return userService.find(name);
    }

    @GetMapping("/ping/{host}")
    public void ping(@PathVariable("host") String host) throws Exception {
        userService.ping(host);
    }

    @PostMapping("/report")
    public String report(@RequestBody String file) {
        return userService.report(file);
    }

    @GetMapping("/fetch")
    public Object fetch(@RequestParam(value = "url", required = false) String url) throws Exception {
        return userService.fetch(url);
    }

    @GetMapping("/eval")
    public Object eval(@RequestHeader("X-Filter") String filter) {
        return userService.evaluate(filter);
    }

    @GetMapping("/safe")
    public String safe(@RequestParam String id, @RequestParam String file) throws Exception {
        userService.pingSafe(id);
        userService.reportSafe(file);
        return userService.findSafe(id);
    }
}
