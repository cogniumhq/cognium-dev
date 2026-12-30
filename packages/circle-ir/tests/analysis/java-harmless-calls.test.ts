import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

/** Java calls named like a sink that what is written at them makes harmless, and near misses. */
describe('Java calls that are harmless as written', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const sinks = async (...body: string[]): Promise<string[]> => {
    const code = `package app;

import java.io.*;
import java.nio.file.*;
import java.util.UUID;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

@RestController
public class Uploads {
  private static final Path STORE = Path.of("/data");
  private Path folder = Path.of("/data");

  @PostMapping("/x")
  public String store(@RequestParam String name, @RequestParam MultipartFile up, @RequestBody byte[] bytes, HttpServletResponse response) throws Exception {
${body.map(l => `    ${l}\n`).join('')}    return "";
  }
}
`;
    const r = await analyze(code, 'app/Uploads.java', 'java');
    // Only what a flow reaches: the sinks of a call without a value are listed, too.
    return (r.taint.flows ?? []).map(f => f.sink_type);
  };

  it.each([
    ['a new temporary file', ['File t = File.createTempFile("a", ".bin");', 'up.transferTo(t);', 'new FileOutputStream(t).write(bytes);']],
    ['a random name in a new folder', ['Path d = Files.createTempDirectory("a");', 'Path t = d.resolve(UUID.randomUUID() + ".bin");', 'Files.copy(up.getInputStream(), t, StandardCopyOption.REPLACE_EXISTING);']],
    ['a random name in a constant folder', ['Path t = STORE.resolve(UUID.randomUUID() + ".bin");', 'Files.copy(up.getInputStream(), t);']],
  ])('a path of the program: %s', async (_what, body) => {
    expect(await sinks(...body)).not.toContain('path_traversal');
  });

  it.each([
    ['a given name in a new folder', ['Path d = Files.createTempDirectory("a");', 'Path t = d.resolve(up.getOriginalFilename());', 'Files.copy(up.getInputStream(), t);']],
    ['a temporary file in a given folder', ['File t = File.createTempFile("a", ".bin", new File(name));', 'new FileOutputStream(t).write(bytes);']],
    ['a path that is set again', ['File t = File.createTempFile("a", ".bin");', 'if (bytes.length > 3) t = new File("/data/" + name);', 'new FileOutputStream(t).write(bytes);']],
    ['a random name behind a given one', ['Path t = Path.of("/data", name, UUID.randomUUID().toString());', 'Files.copy(up.getInputStream(), t);']],
    ['the target of a copy', ['Path t = Files.createTempFile("a", ".bin");', 'Files.copy(t, Path.of("/data", name));']],
  ])('stays reported: %s', async (_what, body) => {
    expect(await sinks(...body)).toContain('path_traversal');
  });

  it('what is written into a file is no page', async () => {
    expect(await sinks('try (OutputStream out = Files.newOutputStream(STORE.resolve("a"))) {', '  out.write(bytes, 0, 5);', '}')).not.toContain('xss');
    expect(await sinks('OutputStream out = new BufferedOutputStream(new FileOutputStream("/data/a"));', 'out.write(bytes);')).not.toContain('xss');
    expect(await sinks('OutputStream out = new BufferedOutputStream(response.getOutputStream());', 'out.write(name.getBytes());')).toContain('xss');
    expect(await sinks('OutputStream out = new FileOutputStream("/data/a");', 'out = response.getOutputStream();', 'out.write(name.getBytes());')).toContain('xss');
  });

  const inFile = async (code: string): Promise<string[]> => {
    const r = await analyze(code, 'app/A.java', 'java');
    return (r.taint.flows ?? []).map(f => f.sink_type);
  };

  const gathers = (declared: string, end: string): string => `package app;
import java.io.*;
import java.net.http.*;
public class A {
  public byte[] read(HttpResponse<InputStream> given) throws IOException {
    InputStream in = given.body();
    ${declared}
    byte[] buf = new byte[1024];
    int n = System.in.read(buf);
    String line = System.getenv("LINE");
    out.write(line.getBytes());
    ${end}
  }
}
`;

  it('what is gathered in memory is no page, unless the file answers a browser', async () => {
    const memory = 'ByteArrayOutputStream out = new ByteArrayOutputStream();';
    expect(await inFile(gathers('OutputStream out = target();', 'return buf;'))).toContain('xss');
    expect(await inFile(gathers(memory, 'return out.toByteArray();'))).not.toContain('xss');
    expect(await inFile(gathers(memory, 'HttpServletResponse r = answer(); out.writeTo(r.getOutputStream()); return buf;'))).toContain('xss');
  });

  const mapped = (mapping: string, body: string): string => `package app;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;
@RestController
public class A {
  ${mapping}
  public ResponseEntity<String> get(@RequestParam String name) throws Exception {
    ${body}
  }

  @GetMapping("/page")
  public ResponseEntity<String> page() {
    return ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body("<p>hello</p>");
  }
}
`;

  it.each([
    ['a JSON type', '@GetMapping("/a")', 'return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(name);'],
    ['a plain text type', '@GetMapping("/a")', 'return ResponseEntity.ok().contentType(MediaType.TEXT_PLAIN).header("X-A", "b").body(name);'],
    ['a mapping that gives JSON alone', '@GetMapping(value = "/a", produces = MediaType.APPLICATION_JSON_VALUE)', 'return ResponseEntity.ok().body(name);'],
  ])('an answer that is no page: %s', async (_what, mapping, body) => {
    expect(await inFile(mapped(mapping, body))).not.toContain('xss');
  });

  it.each([
    ['no type', '@GetMapping("/a")', 'return ResponseEntity.ok().body(name);'],
    ['a page', '@GetMapping("/a")', 'return ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body(name);'],
    ['a type that is given', '@GetMapping("/a")', 'return ResponseEntity.ok().contentType(MediaType.parseMediaType(name)).body(name);'],
    ['a second type', '@GetMapping("/a")', 'return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).header("Content-Type", "text/html").body(name);'],
    ['a picture with scripts', '@GetMapping("/a")', 'return ResponseEntity.ok().contentType(MediaType.valueOf("image/svg+xml")).body(name);'],
    ['a mapping that also gives a page', '@GetMapping(value = "/a", produces = {"application/json", "text/html"})', 'return ResponseEntity.ok().body(name);'],
    ['a mapping for JSON that sets a page', '@GetMapping(value = "/a", produces = "application/json")', 'return ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body(name);'],
  ])('an answer that may be a page stays reported: %s', async (_what, mapping, body) => {
    expect(await inFile(mapped(mapping, body))).toContain('xss');
  });
});
