// CWE-1336 fixture (Java): request value evaluated as Velocity template source.
import java.io.StringWriter;
import javax.servlet.http.HttpServletRequest;
import org.apache.velocity.VelocityContext;
import org.apache.velocity.app.Velocity;

public class Vulnerable {
    public void preview(HttpServletRequest request) throws Exception {
        String tpl = request.getParameter("template");
        Velocity.evaluate(new VelocityContext(), new StringWriter(), "preview", tpl); // FLAG
    }
}
