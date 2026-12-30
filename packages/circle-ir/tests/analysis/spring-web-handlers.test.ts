/** Java Spring: HTML answers, `Location` headers and LDAP searches of handlers. */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const controller = (body: string, { type = '@RestController', mapping = '@GetMapping("/x")', param = '@RequestParam String v', result = 'ResponseEntity<String>' } = {}) => `import org.springframework.web.bind.annotation.*;
${type}
public class Pages {
  private static final Set<String> ALLOWED = Set.of("/a", "/b");
  private static final String TARGET = "Location";
  private final LDAPConnectionPool pool;
  private final LdapTemplate ldapTemplate;
  ${mapping}
  public ${result} show(${param}) throws Exception {
    ${body.split('\n').join('\n    ')}
  }
}
`;
async function has(type: string, code: string): Promise<boolean> {
  const ir = await analyze(code, 'Pages.java', 'java');
  return (ir.taint.flows ?? []).some(f => f.sink_type === type);
}

beforeAll(async () => {
  await initAnalyzer();
});

describe('a request value in an HTML answer', () => {
  const own = { type: '@Api("pages")', mapping: '@ApiGet("/x")' };

  it.each([
    ['under annotations of the project', 'return new ResponseEntity<>("<b>" + v + "</b>", HttpStatus.OK);', own],
    ['with the format in a local', 'String box = "<img src=%s>";\nString page = String.format(box, v);\nreturn new ResponseEntity<>(page, HttpStatus.OK);', {}],
    ['appended in a loop over all parameters', 'String box = "<div>%s</div>";\nStringBuilder page = new StringBuilder();\nfor (Map.Entry<String, String> e : v.entrySet()) {\n  page.append(String.format(box, e.getValue()));\n}\nreturn new ResponseEntity<String>(page.toString(), HttpStatus.OK);', { param: '@RequestParam Map<String, String> v' }],
  ])('reports it %s', async (_name, body, options) => {
    expect(await has('xss', controller(body, options))).toBe(true);
  });

  it.each([
    ['an escaped value in a builder', 'StringBuilder page = new StringBuilder();\nfor (Map.Entry<String, String> e : v.entrySet()) {\n  String safe = StringEscapeUtils.escapeHtml4(e.getValue());\n  page.append("<div>" + safe + "</div>");\n}\nreturn new ResponseEntity<String>(page.toString(), HttpStatus.OK);', { param: '@RequestParam Map<String, String> v' }],
    ['a format without markup', 'String text = "%s";\nString page = String.format(text, v);\nreturn new ResponseEntity<>(page, HttpStatus.OK);', {}],
    ['a method that no request parameter reaches', 'return new ResponseEntity<>("<b>" + v + "</b>", HttpStatus.OK);', { ...own, param: 'String v' }],
    ['a number', 'return new ResponseEntity<>("<b>" + v + "</b>", HttpStatus.OK);', { ...own, param: '@RequestParam int v' }],
  ])('is quiet for %s', async (_name, body, options) => {
    expect(await has('xss', controller(body, options))).toBe(false);
  });
});

describe('a request value in the Location header', () => {
  it.each([
    ['HttpHeaders.setLocation', 'HttpHeaders headers = new HttpHeaders();\nheaders.setLocation(URI.create(v));\nreturn new ResponseEntity<>(headers, HttpStatus.FOUND);'],
    ['the builder', 'return ResponseEntity.status(302).location(URI.create(v)).build();'],
    ['a named header', 'return ResponseEntity.status(HttpStatus.SEE_OTHER).header("Location", v).build();'],
    ['a constant with the name', 'return ResponseEntity.status(HttpStatus.FOUND).header(TARGET, v).build();'],
    ['a list of values', 'MultiValueMap<String, String> h = new HttpHeaders();\nh.put(TARGET, new ArrayList<>());\nh.get(TARGET).add(v);\nreturn new ResponseEntity<>(h, HttpStatus.FOUND);'],
    ['a host without the slash that ends it', 'return ResponseEntity.status(302).header("Location", "https://shop.example" + v).build();'],
    ['a lone slash', 'return ResponseEntity.status(302).header("Location", "/" + v).build();'],
    ['a check whose answer is not used', 'if (!ALLOWED.contains(v)) {\n  log.warn("odd");\n}\nreturn ResponseEntity.status(302).header("Location", v).build();'],
    ['a list that another branch asks', 'if (ALLOWED.contains(v)) {\n  count++;\n}\nreturn ResponseEntity.status(302).header("Location", v).build();'],
  ])('reports %s', async (_name, body) => {
    expect(await has('open_redirect', controller(body))).toBe(true);
  });

  it.each([
    ['the address of a new object', 'return ResponseEntity.status(HttpStatus.CREATED).header("Location", v).build();'],
    ['a path of the own site', 'return ResponseEntity.status(302).header("Location", "/orders/" + v).build();'],
    ['a path on a fixed host', 'return ResponseEntity.status(302).location(URI.create("https://shop.example/" + v)).build();'],
    ['a list of addresses around it', 'if (ALLOWED.contains(v)) {\n  return ResponseEntity.status(302).header("Location", v).build();\n}\nreturn null;'],
    ['a list of addresses above it', 'if (!ALLOWED.contains(v)) {\n  return null;\n}\nreturn ResponseEntity.status(302).header("Location", v).build();'],
    ['an address looked up by a key', 'return ResponseEntity.status(302).header("Location", TARGETS.get(v)).build();'],
    ['another header', 'return ResponseEntity.status(302).header("X-Name", v).build();'],
  ])('is quiet for %s', async (_name, body) => {
    expect(await has('open_redirect', controller(body))).toBe(false);
  });

  it('is quiet for sendRedirect to a path of the own site, not for one to the value', async () => {
    const options = { param: '@RequestParam String v, HttpServletResponse res', result: 'void' };
    expect(await has('open_redirect', controller('res.sendRedirect("/find?q=" + v);', options))).toBe(false);
    expect(await has('open_redirect', controller('res.sendRedirect(v);', options))).toBe(true);
    expect(await has('open_redirect', controller('res.sendRedirect("//" + v);', options))).toBe(true);
  });
});

describe('a request value in an LDAP filter', () => {
  it.each([
    ['the UnboundID SDK', 'String f = "(&(uid=" + v + ")(objectClass=person))";\nreturn pool.search("dc=x", SearchScope.SUB, f);'],
    ['Spring LDAP', 'return ldapTemplate.search("ou=people", "(uid=" + v + ")", mapper);'],
  ])('reports %s', async (_name, body) => {
    expect(await has('ldap_injection', controller(body, { result: 'Object' }))).toBe(true);
  });

  it.each([
    ['a filter made of parts', 'Filter f = Filter.createEqualityFilter("uid", v);\nreturn pool.search("dc=x", SearchScope.SUB, f);'],
    ['an encoded value', 'return pool.search("dc=x", SearchScope.SUB, "(uid=" + Filter.encodeValue(v) + ")");'],
  ])('is quiet for %s', async (_name, body) => {
    expect(await has('ldap_injection', controller(body, { result: 'Object' }))).toBe(false);
  });
});

describe('the body of a request taken as a whole', () => {
  it.each(['HttpEntity<String> v', 'RequestEntity<String> v'])('is user input in show(%s)', async param => {
    expect(await has('ldap_injection', controller('String f = "(uid=" + v.getBody() + ")";\nreturn ldapTemplate.search("ou=people", f, mapper);', { param, result: 'Object' }))).toBe(true);
  });

  it('is not the body of an answer', async () => {
    expect(await has('ldap_injection', controller('String f = "(uid=" + v.getBody() + ")";\nreturn ldapTemplate.search("ou=people", f, mapper);', { param: 'ResponseEntity<String> v', result: 'Object', mapping: '' }))).toBe(false);
  });
});
