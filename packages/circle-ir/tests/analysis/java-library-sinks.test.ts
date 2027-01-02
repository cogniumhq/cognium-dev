/** Java: holes behind common libraries and Spring conventions, each beside its harmless twin. */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, analyzeProject, initAnalyzer } from '../../src/index.js';
import { isSupertypeLifecycleMethod } from '../../src/analysis/entry-point-detection.js';

beforeAll(async () => { await initAnalyzer(); });

async function types(code: string, file = 'src/main/java/app/A.java'): Promise<string[]> {
  const r = await analyze(code, file, 'java');
  return [...new Set((r.taint.flows ?? []).map(f => f.sink_type as string))].sort();
}
async function rules(code: string, file = 'src/main/java/app/A.java'): Promise<string[]> {
  const r = await analyze(code, file, 'java');
  return (r.findings ?? []).map(f => f.rule_id);
}
const handler = (body: string, imports = '', sig = '@RequestParam String url', returns = 'String'): string => `package app;
import org.springframework.web.bind.annotation.*;
import org.springframework.stereotype.Controller;
${imports}
@Controller
public class A {
  @GetMapping("/a")
  public ${returns} a(${sig}) throws Exception {
${body}
  }
}
`;

describe('library calls', () => {
  it.each([
    ['dom4j', 'xxe', 'import org.dom4j.io.SAXReader;', 'SAXReader r = new SAXReader();', 'r.read(new java.io.StringReader(url));'],
    ['JDOM', 'xxe', 'import org.jdom2.input.SAXBuilder;', 'SAXBuilder r = new SAXBuilder();', 'r.build(new java.io.StringReader(url));'],
    ['Digester', 'xxe', 'import org.apache.commons.digester3.Digester;', 'Digester r = new Digester();', 'r.parse(new java.io.StringReader(url));'],
  ])('%s reads a document of the request', async (_name, type, imports, made, call) => {
    expect(await types(handler(`${made}\n${call}\nreturn "ok";`, imports))).toContain(type);
    // With the document type switched off, and for a class of the project with the same name.
    expect(await types(handler(`${made}\nr.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\n${call}\nreturn "ok";`, imports))).not.toContain(type);
    expect(await types(handler(`${made}\n${call}\nreturn "ok";`, 'import app.io.*;'))).not.toContain(type);
  });
  it('one-call requests of Hutool', async () => {
    expect(await types(handler('return HttpUtil.get(url);', 'import cn.hutool.http.HttpUtil;'))).toContain('ssrf');
    expect(await types(handler('return HttpUtil.get(url);', 'import app.util.HttpUtil;'))).not.toContain('ssrf');
  });
  it('a database address of the request', async () => {
    expect(await types(handler('DriverManager.getConnection(url);\nreturn "ok";', 'import java.sql.DriverManager;'))).toContain('ssrf');
    expect(await types(handler('DriverManager.getConnection("jdbc:h2:mem:a", url, "");\nreturn "ok";', 'import java.sql.DriverManager;'))).not.toContain('ssrf');
  });
  it('a QLExpress script of the request', async () => {
    const imports = 'import com.ql.util.express.*;';
    const run = 'ExpressRunner runner = new ExpressRunner();\nrunner.execute(url, new DefaultContext<String, Object>(), null, true, false);\nreturn "ok";';
    expect(await types(handler(run, imports))).toContain('code_injection');
    expect(await types(handler(`QLExpressRunStrategy.setForbidInvokeSecurityRiskMethods(true);\n${run}`, imports))).not.toContain('code_injection');
  });
});

describe('Spring handlers', () => {
  it('a redirect named in the returned view', async () => {
    expect(await types(handler('return "redirect:" + url;'))).toContain('open_redirect');
    expect(await types(handler('return "redirect:/home?from=" + url;'))).not.toContain('open_redirect');
    expect(await types(handler('if (!url.equals("/home")) { return "error"; }\nreturn "redirect:" + url;'))).not.toContain('open_redirect');
  });
  it('an address opened through URL', async () => {
    expect(await types(handler('URL u = new URL(url);\njava.io.InputStream in = u.openStream();\nreturn "ok";', 'import java.net.URL;'))).toContain('ssrf');
    expect(await types(handler('URL u = new URL("https://api.example.com/v1/" + url);\njava.io.InputStream in = u.openStream();\nreturn "ok";', 'import java.net.URL;'))).not.toContain('ssrf');
  });
  it('a String parameter without an annotation comes from the request', async () => {
    const source = async (code: string): Promise<boolean> =>
      (await analyze(code, 'src/main/java/app/A.java', 'java')).taint.sources.some(s => s.type === 'http_param' && s.variable === 'url');
    const code = handler('return "ok";', '', 'String url');
    expect(await source(code)).toBe(true);
    // A path that says who set it, and a method that is not mapped.
    expect(await source(handler('return "ok";', '', '@Value("${app.url}") String url'))).toBe(false);
    expect(await source(code.replace('@GetMapping("/a")\n', ''))).toBe(false);
  });
  it('a web socket message comes from outside', () => {
    expect(isSupertypeLifecycleMethod('TextWebSocketHandler', 'handleTextMessage')).toBe(true);
    expect(isSupertypeLifecycleMethod('MessageHandler.Whole<String>', 'onMessage') || isSupertypeLifecycleMethod('Whole', 'onMessage')).toBe(true);
    expect(isSupertypeLifecycleMethod('TextWebSocketHandler', 'close')).toBe(false);
  });
});

describe('deserialization', () => {
  it('a plain Yaml beside a safe one', async () => {
    const both = `package app;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.springframework.web.bind.annotation.*;
@RestController
public class A {
  @PostMapping("/bad")
  public void bad(@RequestBody String text) {
    Yaml y = new Yaml();
    y.load(text);
  }
  @PostMapping("/good")
  public void good(@RequestBody String text) {
    Yaml y = new Yaml(new SafeConstructor());
    y.load(text);
  }
}
`;
    const r = await analyze(both, 'src/main/java/app/A.java', 'java');
    const at = (r.taint.flows ?? []).filter(f => f.sink_type === 'deserialization').map(f => f.sink_line);
    expect(at).toContain(10);
    expect(at).not.toContain(16);
  });
});

describe('credentials that their use names', () => {
  const jwt = (value: string, use: string): string => `package app;
import com.auth0.jwt.algorithms.Algorithm;
public class A {
  private static final String SECRET = "${value}";
  Object a() { return ${use}; }
}
`;
  it('a key that signs a token', async () => {
    expect(await rules(jwt('123456', 'Algorithm.HMAC256(SECRET)'))).toContain('hardcoded-credential');
    expect(await rules(jwt('123456', 'Messages.text(SECRET)'))).not.toContain('hardcoded-credential');
  });
  it('an account of the security configuration', async () => {
    const auth = (value: string): string => `package app;
public class A {
  void a(AuthenticationManagerBuilder auth) throws Exception {
    auth.inMemoryAuthentication().withUser("admin").password(${value}).roles("ADMIN");
  }
}
`;
    expect(await rules(auth('"{noop}winter24"'))).toContain('hardcoded-credential');
    expect(await rules(auth('settings.adminPassword()'))).not.toContain('hardcoded-credential');
  });
});

describe('a token that is decoded', () => {
  const decode = (first: string): string => `package app;
import com.auth0.jwt.JWT;
import com.auth0.jwt.interfaces.JWTVerifier;
public class A {
  String user(String token, JWTVerifier verifier) {
    ${first}
    return JWT.decode(token).getClaim("user").asString();
  }
}
`;
  it('is quiet once the same token was verified', async () => {
    const plain = await rules(decode('log(token);'));
    const other = await rules(decode('verifier.verify(refresh);'));
    const verified = await rules(decode('verifier.verify(token);'));
    expect(plain.length).toBe(verified.length + 1);
    expect(other.length).toBe(verified.length + 1);
  });
});

describe('MyBatis statements that paste a value', () => {
  const run = async (hole: string, type = 'String'): Promise<boolean> => {
    const r = await analyzeProject([
      { filePath: 'src/A.java', language: 'java', code: `package app;
import org.springframework.web.bind.annotation.*;
import app.dao.UserMapper;
@RestController
public class A {
  private UserMapper userMapper;
  @GetMapping("/a")
  public Object a(@RequestParam ${type} name) {
    return userMapper.byName(name);
  }
}
` },
      { filePath: 'src/UserMapper.java', language: 'java', code: `package app.dao;
import org.apache.ibatis.annotations.*;
@Mapper
public interface UserMapper {
  java.util.List<Object> byName(@Param("name") ${type} name);
}
` },
    ], { resources: new Map([['src/main/resources/mapper/UserMapper.xml',
      `<mapper namespace="app.dao.UserMapper">\n<select id="byName">select * from users where name like '%${hole}%'</select>\n</mapper>`]]) });
    return r.files.some(f => (f.analysis.taint.flows ?? []).some(x => x.sink_type === 'sql_injection'));
  };
  it('reports the call of the mapper', async () => {
    expect(await run('${name}')).toBe(true);
    expect(await run('#{name}')).toBe(false);
    expect(await run('${name}', 'Integer')).toBe(false);
  });
});

describe('settings and values beside the call', () => {
  it('JSON that picks its own class', async () => {
    const read = (typing: string, target: string): string => handler(
      `ObjectMapper mapper = new ObjectMapper();\n${typing}\nObject o = mapper.readValue(url, ${target});\nreturn "ok";`,
      'import com.fasterxml.jackson.databind.ObjectMapper;');
    expect(await types(read('mapper.enableDefaultTyping();', 'Object.class'))).toContain('deserialization');
    expect(await types(read('', 'Object.class'))).not.toContain('deserialization');
  });
  it('an AES key written as Base64', async () => {
    const key = (name: string, value: string): string => `package app;
public class A {
  byte[] ${name} = java.util.Base64.getDecoder().decode("${value}");
}
`;
    expect(await rules(key('KEY', 'q83vEjRWeJCrze8SNFZ4kA=='))).toContain('hardcoded-credential');
    expect(await rules(key('ICON', 'q83vEjRWeJCrze8SNFZ4kA=='))).not.toContain('hardcoded-credential');
    expect(await rules(key('PUBLIC_KEY', 'q83vEjRWeJCrze8SNFZ4kA=='))).not.toContain('hardcoded-credential');
  });
  it('a request value that is the whole page', async () => {
    const page = (sig: string, body: string): string => handler(body, '', sig).replace('  public String', '  @ResponseBody\n  public String');
    expect(await types(page('String name', 'return name;'))).toContain('xss');
    expect(await types(page('@RequestBody String name', 'return name;'))).not.toContain('xss');
    expect(await types(page('String name', 'name = clean(name);\nreturn name;'))).not.toContain('xss');
  });
});

describe('application.properties', () => {
  it('opens the management endpoints of Spring Boot 1', async () => {
    const found = async (text: string): Promise<boolean> => {
      const r = await analyzeProject([{ filePath: 'src/A.java', language: 'java', code: 'package app;\npublic class A {}\n' }],
        { resources: new Map([['src/main/resources/application.properties', text]]) });
      return JSON.stringify(r).includes('actuator-exposed');
    };
    expect(await found('management.security.enabled=false\n')).toBe(true);
    expect(await found('management.security.enabled=true\n')).toBe(false);
  });
});
