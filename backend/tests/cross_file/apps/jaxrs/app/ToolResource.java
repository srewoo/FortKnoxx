package app;

import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.PathParam;
import javax.ws.rs.QueryParam;

@Path("/tools")
public class ToolResource {
    private final Runner runner = new Runner();

    @GET
    @Path("/run")
    public void run(@QueryParam("cmd") String cmd) throws Exception {
        runner.run(cmd);
    }

    @GET
    @Path("/logs/{name}")
    public String log(@PathParam("name") String name) throws Exception {
        return runner.log(name);
    }
}
