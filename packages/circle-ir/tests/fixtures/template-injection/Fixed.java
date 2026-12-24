// CWE-1336 fixture (Java): fixed Velocity template with request value as context data.
import java.io.StringWriter;
import javax.servlet.http.HttpServletRequest;
import org.apache.velocity.VelocityContext;
import org.apache.velocity.app.Velocity;

public class Fixed {
    public void preview(HttpServletRequest request) throws Exception {
        String name = request.getParameter("name");
        VelocityContext ctx = new VelocityContext();
        ctx.put("name", name);
        Velocity.evaluate(ctx, new StringWriter(), "preview", "Hello $name");
    }
}
