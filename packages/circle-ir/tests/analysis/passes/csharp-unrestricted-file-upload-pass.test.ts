
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const hits = (r: Awaited<ReturnType<typeof analyze>>) =>
  (r.findings ?? []).filter((f) => f.rule_id === 'csharp-unrestricted-file-upload');
const on = { csharpUnrestrictedFileUpload: true };

const formFile = [
  'using Microsoft.AspNetCore.Http;',
  'using System.IO;',
  'public class UploadController {',
  '  public void Save(IFormFile file) {',
  '    var path = Path.Combine("uploads", file.FileName);',
  '    using var stream = new FileStream(path, FileMode.Create);',
  '    file.CopyTo(stream);',
  '  }',
  '}',
  '',
].join('\n');

describe('CsharpUnrestrictedFileUploadPass (CWE-434, opt-in)', () => {
  it('emits nothing when the option is omitted', async () => {
    const r = await analyze(formFile, 'Upload.cs', 'csharp');
    expect(hits(r)).toHaveLength(0);
  });

  it('respects disabledPasses when the option is on', async () => {
    const r = await analyze(formFile, 'Upload.cs', 'csharp', {
      csharpUnrestrictedFileUpload: true,
      disabledPasses: ['csharp-unrestricted-file-upload'],
    });
    expect(hits(r)).toHaveLength(0);
  });

  it('reports IFormFile saved with the client file name', async () => {
    const r = await analyze(formFile, 'Upload.cs', 'csharp', on);
    expect(hits(r)).toHaveLength(1);
    expect(hits(r)[0].cwe).toBe('CWE-434');
  });

  it('reports HttpPostedFile.SaveAs with the client file name', async () => {
    const code = [
      'using System.Web;',
      'public class Upload {',
      '  public void Save(HttpPostedFile file) {',
      '    file.SaveAs(Server.MapPath("~/uploads/" + file.FileName));',
      '  }',
      '}',
      '',
    ].join('\n');
    const r = await analyze(code, 'Upload.cs', 'csharp', on);
    expect(hits(r)).toHaveLength(1);
  });

  it('still reports when only Path.GetFileName strips the directory', async () => {
    const code = [
      'using Microsoft.AspNetCore.Http;',
      'using System.IO;',
      'public class UploadController {',
      '  public void Save(IFormFile file) {',
      '    var path = Path.Combine("uploads", Path.GetFileName(file.FileName));',
      '    using var stream = new FileStream(path, FileMode.Create);',
      '    file.CopyTo(stream);',
      '  }',
      '}',
      '',
    ].join('\n');
    const r = await analyze(code, 'Upload.cs', 'csharp', on);
    expect(hits(r)).toHaveLength(1);
  });

  it('quiet when the method checks Path.GetExtension', async () => {
    const code = [
      'using Microsoft.AspNetCore.Http;',
      'using System.IO;',
      'public class UploadController {',
      '  public void Save(IFormFile file) {',
      '    var ext = Path.GetExtension(file.FileName);',
      '    if (ext != ".png" && ext != ".jpg") return;',
      '    var path = Path.Combine("uploads", Path.GetFileName(file.FileName));',
      '    using var stream = new FileStream(path, FileMode.Create);',
      '    file.CopyTo(stream);',
      '  }',
      '}',
      '',
    ].join('\n');
    const r = await analyze(code, 'Upload.cs', 'csharp', on);
    expect(hits(r)).toHaveLength(0);
  });

  it('quiet when the method checks ContentType', async () => {
    const code = [
      'using Microsoft.AspNetCore.Http;',
      'using System.IO;',
      'public class UploadController {',
      '  public void Save(IFormFile file) {',
      '    if (file.ContentType != "image/png") return;',
      '    var path = Path.Combine("uploads", file.FileName);',
      '    using var stream = new FileStream(path, FileMode.Create);',
      '    file.CopyTo(stream);',
      '  }',
      '}',
      '',
    ].join('\n');
    const r = await analyze(code, 'Upload.cs', 'csharp', on);
    expect(hits(r)).toHaveLength(0);
  });

  it('quiet when the upload is not saved', async () => {
    const code = [
      'using Microsoft.AspNetCore.Http;',
      'public class UploadController {',
      '  public string Name(IFormFile file) {',
      '    return file.FileName;',
      '  }',
      '}',
      '',
    ].join('\n');
    const r = await analyze(code, 'Upload.cs', 'csharp', on);
    expect(hits(r)).toHaveLength(0);
  });

  it('quiet for Go, which the existing upload pass covers', async () => {
    const code = [
      'package main',
      'import (',
      '  "io"',
      '  "net/http"',
      '  "os"',
      ')',
      'func upload(w http.ResponseWriter, r *http.Request) {',
      '  file, header, _ := r.FormFile("file")',
      '  dst, _ := os.Create(header.Filename)',
      '  io.Copy(dst, file)',
      '}',
      '',
    ].join('\n');
    const r = await analyze(code, 'a.go', 'go', on);
    expect(hits(r)).toHaveLength(0);
  });

  it('quiet when the file is saved under a generated name', async () => {
    const code = [
      'using Microsoft.AspNetCore.Http;',
      'using System;',
      'using System.IO;',
      'public class UploadController {',
      '  public void Save(IFormFile file) {',
      '    var original = file.FileName;',
      '    var path = Path.Combine("uploads", Guid.NewGuid().ToString());',
      '    using var stream = new FileStream(path, FileMode.Create);',
      '    file.CopyTo(stream);',
      '  }',
      '}',
      '',
    ].join('\n');
    const r = await analyze(code, 'Upload.cs', 'csharp', on);
    expect(hits(r)).toHaveLength(0);
  });

  it('reports when the extension is kept but not compared', async () => {
    const code = [
      'using Microsoft.AspNetCore.Http;',
      'using System;',
      'using System.IO;',
      'public class UploadController {',
      '  public void Save(IFormFile file) {',
      '    var path = Path.Combine("uploads", Guid.NewGuid() + Path.GetExtension(file.FileName));',
      '    using var stream = new FileStream(path, FileMode.Create);',
      '    file.CopyTo(stream);',
      '  }',
      '}',
      '',
    ].join('\n');
    const r = await analyze(code, 'Upload.cs', 'csharp', on);
    expect(hits(r)).toHaveLength(1);
  });

  it('quiet for common extension and content-type checks', async () => {
    const bodies = [
      '    if (!file.ContentType.StartsWith("image/")) return;',
      '    if (Path.GetExtension(file.FileName).ToLower() != ".png") return;',
      '    var ext = Path.GetExtension(file.FileName);\n    if (!ext.Equals(".png", StringComparison.OrdinalIgnoreCase)) return;',
      '    var ext = Path.GetExtension(file.FileName);\n    switch (ext) { case ".png": break; default: return; }',
      '    if (!_allowedExtensions.Contains(Path.GetExtension(file.FileName))) return;',
      '    if (!permitted.Contains(Path.GetExtension(file.FileName))) return;',
    ];
    for (const check of bodies) {
      const code = [
        'using Microsoft.AspNetCore.Http;',
        'using System.IO;',
        'public class UploadController {',
        '  public void Save(IFormFile file) {',
        check,
        '    var path = Path.Combine("uploads", file.FileName);',
        '    using var stream = new FileStream(path, FileMode.Create);',
        '    file.CopyTo(stream);',
        '  }',
        '}',
        '',
      ].join('\n');
      const r = await analyze(code, 'Upload.cs', 'csharp', on);
      expect(hits(r), check).toHaveLength(0);
    }
  });

  it('still reports when the only comparison is against null', async () => {
    const code = [
      'using Microsoft.AspNetCore.Http;',
      'using System.IO;',
      'public class UploadController {',
      '  public void Save(IFormFile file) {',
      '    if (file.ContentType != null) { }',
      '    var path = Path.Combine("uploads", file.FileName);',
      '    using var stream = new FileStream(path, FileMode.Create);',
      '    file.CopyTo(stream);',
      '  }',
      '}',
      '',
    ].join('\n');
    const r = await analyze(code, 'Upload.cs', 'csharp', on);
    expect(hits(r)).toHaveLength(1);
  });

  it('still reports null, empty, and unrelated comparisons', async () => {
    const checks = [
      '    var ext = Path.GetExtension(file.FileName);\n    if (ext is null) return;',
      '    var ext = Path.GetExtension(file.FileName);\n    if (ext == "") return;',
      '    var ext = Path.GetExtension(file.FileName);\n    var text = "go";\n    if (text != "go") return;\n    var kept = Path.GetExtension(file.FileName);',
    ];
    for (const check of checks) {
      const code = [
        'using Microsoft.AspNetCore.Http;',
        'using System.IO;',
        'public class UploadController {',
        '  public void Save(IFormFile file) {',
        check,
        '    var path = Path.Combine("uploads", Guid.NewGuid() + Path.GetExtension(file.FileName));',
        '    using var stream = new FileStream(path, FileMode.Create);',
        '    file.CopyTo(stream);',
        '  }',
        '}',
        '',
      ].join('\n');
      const r = await analyze(code, 'Upload.cs', 'csharp', on);
      expect(hits(r), check).toHaveLength(1);
    }
  });

  it('stays quiet for EndsWith, nested GetFileName, string.Equals, Array.IndexOf, split ext assignment, and ContentType switch/var checks', async () => {
    const cases = [
      `public class U { public void A(IFormFile file) { if (!file.FileName.EndsWith(".png")) return; using var s = new FileStream(Path.Combine("/up", file.FileName), FileMode.Create); file.CopyTo(s); } }`,
      `public class U { public void B(IFormFile file, string[] allowed) { if (!allowed.Any(x => file.FileName.EndsWith(x))) return; using var s = new FileStream(Path.Combine("/up", file.FileName), FileMode.Create); file.CopyTo(s); } }`,
      `public class U { public void C(IFormFile file) { if (Path.GetExtension(Path.GetFileName(file.FileName)) != ".png") return; using var s = new FileStream(Path.Combine("/up", file.FileName), FileMode.Create); file.CopyTo(s); } }`,
      `public class U { public void D(IFormFile file) { var ext = Path.GetExtension(file.FileName); if (!string.Equals(ext, ".png", StringComparison.OrdinalIgnoreCase)) return; using var s = new FileStream(Path.Combine("/up", file.FileName), FileMode.Create); file.CopyTo(s); } }`,
      `public class U { public void E(IFormFile file, string[] allowed) { var ext = Path.GetExtension(file.FileName); if (Array.IndexOf(allowed, ext) < 0) return; using var s = new FileStream(Path.Combine("/up", file.FileName), FileMode.Create); file.CopyTo(s); } }`,
      `public class U { public void F(IFormFile file) { string ext; ext = Path.GetExtension(file.FileName); if (ext != ".png") return; using var s = new FileStream(Path.Combine("/up", file.FileName), FileMode.Create); file.CopyTo(s); } }`,
      `public class U { public void G(IFormFile file) { switch (file.ContentType) { case "image/png": break; default: return; } using var s = new FileStream(Path.Combine("/up", file.FileName), FileMode.Create); file.CopyTo(s); } }`,
      `public class U { public void H(IFormFile file) { var type = file.ContentType; if (type != "image/png") return; using var s = new FileStream(Path.Combine("/up", file.FileName), FileMode.Create); file.CopyTo(s); } }`,
    ];
    for (const code of cases) {
      const res = await analyze(code, 'Upload.cs', 'csharp', { csharpUnrestrictedFileUpload: true });
      const hits = res.findings.filter((f) => f.rule_id === 'csharp-unrestricted-file-upload');
      expect(hits).toEqual([]);
    }
  });
});
