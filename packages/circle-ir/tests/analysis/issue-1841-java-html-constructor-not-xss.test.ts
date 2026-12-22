/**
 * #1841 — a Java class that happens to be named `Html` is not an XSS sink.
 *
 * The axum `Html(...)` response sink had no `languages` scope, so it matched
 * any `new Html(...)` by name. Shape: a scoring config that reads Boolean
 * switches from a YAML map and picks constant HTML snippets.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const CONFIG_HTML_CLASS = `
package demo.score;

import java.io.FileInputStream;
import java.io.InputStream;
import java.util.Map;
import org.yaml.snakeyaml.Yaml;

public class Settings {
    public final boolean quietMode;
    public final Output output;

    public static Settings fromFile(String path) throws Exception {
        try (InputStream in = new FileInputStream(path)) {
            Map<String, Object> raw = new Yaml().load(in);
            return new Settings(raw);
        }
    }

    private Settings(Map<String, Object> raw) {
        quietMode = (Boolean) raw.get("quietMode");
        output = new Output(raw);
    }

    public static class Output {
        public final Html html;

        Output(Map<String, Object> raw) {
            html = new Html(raw);
        }

        public static class Html {
            private static final String LINK = "<p>See the project page.</p>";
            private static final String NOTE = "<p>Precision is shown.</p>";
            public final String link;
            public final String note;

            Html(Map<String, Object> raw) {
                link = (Boolean) raw.get("showLink") ? LINK : "";
                note = (Boolean) raw.get("showNote") ? NOTE : "";
            }
        }
    }
}
`;

const SERVLET_WRITER = `
package demo.web;

import java.io.IOException;
import java.io.PrintWriter;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class Greet extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String name = req.getParameter("name");
        PrintWriter out = resp.getWriter();
        out.println("<h1>Hello " + name + "</h1>");
    }
}
`;

const AXUM_HTML = `
use axum::extract::Query;
use axum::response::Html;
use std::collections::HashMap;

async fn greet(Query(params): Query<HashMap<String, String>>) -> Html<String> {
    let name = params.get("name").cloned().unwrap_or_default();
    Html(format!("<h1>Hello {}</h1>", name))
}
`;

describe('#1841 Java `new Html(...)` is not an XSS sink', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('reports no CWE-79 for a config class named Html fed only Booleans', async () => {
    const r = await analyze(CONFIG_HTML_CLASS, 'Settings.java', 'java');
    expect((r.taint?.sinks ?? []).filter(s => s.type === 'xss')).toEqual([]);
    expect((r.taint?.flows ?? []).filter(f => f.sink_type === 'xss')).toEqual([]);
  });

  it('still reports a request string written to the servlet response', async () => {
    const r = await analyze(SERVLET_WRITER, 'Greet.java', 'java');
    const flows = (r.taint?.flows ?? []).filter(f => f.sink_type === 'xss');
    expect(flows.some(f => f.sink_line === 14)).toBe(true);
  });

  it('keeps axum Html(...) as an XSS sink in Rust', async () => {
    const r = await analyze(AXUM_HTML, 'greet.rs', 'rust');
    const sinks = (r.taint?.sinks ?? []).filter(s => s.type === 'xss');
    expect(sinks.some(s => s.method === 'Html' && s.line === 8)).toBe(true);
  });
});
