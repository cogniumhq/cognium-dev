package fixtures;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class HeadersOsLookupSafePayload extends HttpServlet {

    @Override
    public void doPost(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        String param = "";
        java.util.Enumeration<String> headers = request.getHeaders("BenchmarkTest");
        if (headers != null && headers.hasMoreElements()) {
            param = headers.nextElement();
        }
        param = java.net.URLDecoder.decode(param, "UTF-8");

        List<String> argList = new ArrayList<String>();

        String osName = System.getProperty("os.name");
        if (osName.indexOf("Windows") != -1) {
            argList.add("cmd.exe");
            argList.add("/c");
        } else {
            argList.add("sh");
            argList.add("-c");
        }

        argList.add("echo safe");

        ProcessBuilder pb = new ProcessBuilder();
        pb.command(argList);
        Process p = pb.start();
        p.getInputStream().close();
    }
}
