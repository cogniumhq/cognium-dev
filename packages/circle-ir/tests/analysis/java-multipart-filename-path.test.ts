/**
 * Java: the client's upload file name reaching a file-system path is path
 * traversal (CWE-22).
 *
 *     String name = file.getOriginalFilename().replace(" ", "_");
 *     Path p = Paths.get(UPLOAD_DIR, name);
 *     Files.write(p, file.getBytes());
 *
 * was not reported: `getOriginalFilename()` is a registered source, but
 * constant propagation did not seed it, so its "tracked and never tainted"
 * verdict on `p` vetoed the flow. Spring `MultipartFile.getOriginalFilename()`
 * and Servlet `Part.getSubmittedFileName()` now seed it too. A random name, a
 * base name that is normalised and checked with `startsWith(base)`, and
 * `Path.getFileName()` stay clean.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

type Result = Awaited<ReturnType<typeof analyze>>;

const controller = (body: string[]) => [
  'package com.example.upload;',
  '',
  'import java.io.File;',
  'import java.io.IOException;',
  'import java.io.InputStream;',
  'import java.nio.file.Files;',
  'import java.nio.file.Path;',
  'import java.nio.file.Paths;',
  'import java.nio.file.StandardCopyOption;',
  'import java.util.UUID;',
  'import javax.servlet.http.Part;',
  'import org.apache.commons.io.FilenameUtils;',
  'import org.springframework.web.bind.annotation.PostMapping;',
  'import org.springframework.web.bind.annotation.RequestParam;',
  'import org.springframework.web.bind.annotation.RestController;',
  'import org.springframework.web.multipart.MultipartFile;',
  '',
  '@RestController',
  'public class UploadController {',
  '    private static final String UPLOAD_DIR = "/srv/uploads";',
  '',
  '    @PostMapping("/upload")',
  '    public String upload(@RequestParam("image") MultipartFile file, Part part) throws IOException {',
  ...body.map(l => `        ${l}`),
  '        return "ok";',
  '    }',
  '}',
].join('\n');

/** Line of the first body statement. */
const B = 24;

const traversal = async (body: string[]): Promise<number[][]> => {
  const r: Result = await analyze(controller(body), 'UploadController.java', 'java');
  return (r.taint.flows ?? []).filter(f => f.sink_type === 'path_traversal').map(f => [f.source_line, f.sink_line]);
};

beforeAll(async () => {
  await initAnalyzer();
});

describe('Java: upload file name into a path', () => {
  it('getOriginalFilename().replace(...) → Paths.get → Files.write', async () => {
    const f = await traversal([
      'String name = file.getOriginalFilename().replace(" ", "_");',
      'Path p = Paths.get(UPLOAD_DIR, name);',
      'Files.write(p, file.getBytes());',
    ]);
    expect(f).toContainEqual([B, B + 2]);
  });

  it('Paths.get(dir).resolve(getOriginalFilename()) → Files.copy', async () => {
    const f = await traversal([
      'Path p = Paths.get(UPLOAD_DIR).resolve(file.getOriginalFilename());',
      'Files.copy(file.getInputStream(), p, StandardCopyOption.REPLACE_EXISTING);',
    ]);
    expect(f.some(([, sink]) => sink === B + 1)).toBe(true);
  });

  it('Files.newOutputStream(Paths.get(dir, name))', async () => {
    const f = await traversal([
      'String name = file.getOriginalFilename();',
      'try (java.io.OutputStream out = Files.newOutputStream(Paths.get(UPLOAD_DIR, name))) {',
      '    out.flush();',
      '}',
    ]);
    expect(f.some(([, sink]) => sink === B + 1)).toBe(true);
  });

  it('transferTo(new File(dir, name))', async () => {
    const f = await traversal([
      'String name = file.getOriginalFilename().trim();',
      'file.transferTo(new File(UPLOAD_DIR, name));',
    ]);
    expect(f.some(([, sink]) => sink === B + 1)).toBe(true);
  });

  it('Servlet Part.getSubmittedFileName() → Files.copy', async () => {
    const f = await traversal([
      'String name = part.getSubmittedFileName().toLowerCase();',
      'Path target = Paths.get(UPLOAD_DIR, name);',
      'try (InputStream in = part.getInputStream()) {',
      '    Files.copy(in, target);',
      '}',
    ]);
    expect(f).toContainEqual([B, B + 3]);
  });

  it('no flow: a random file name', async () => {
    expect(await traversal([
      'Path p = Paths.get(UPLOAD_DIR, UUID.randomUUID().toString());',
      'Files.write(p, file.getBytes());',
      'Files.copy(file.getInputStream(), Paths.get(UPLOAD_DIR, UUID.randomUUID() + ".bin"));',
      'file.transferTo(new File(UPLOAD_DIR, UUID.randomUUID().toString()));',
    ])).toEqual([]);
  });

  it('no flow: base name, normalised and checked against the upload directory', async () => {
    expect(await traversal([
      'Path base = Paths.get(UPLOAD_DIR).toAbsolutePath().normalize();',
      'String name = FilenameUtils.getName(file.getOriginalFilename());',
      'Path p = base.resolve(name).normalize();',
      'if (!p.startsWith(base)) {',
      '    throw new IOException("bad name");',
      '}',
      'Files.write(p, file.getBytes());',
    ])).toEqual([]);
  });

  it('no flow: only the last path element is kept', async () => {
    expect(await traversal([
      'String name = Paths.get(file.getOriginalFilename()).getFileName().toString();',
      'Files.write(Paths.get(UPLOAD_DIR, name), file.getBytes());',
    ])).toEqual([]);
  });
});
