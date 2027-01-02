import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const RULE = 'spring-handler-without-auth';
const FILE = 'src/main/java/app/notes/NoteController.java';
const hits = (r: Awaited<ReturnType<typeof analyze>>) => (r.findings ?? []).filter((f) => f.rule_id === RULE);
const on = { springHandlerWithoutAuth: true };
const run = async (code: string, file = FILE) => hits(await analyze(code, file, 'java', on));

const controller = (handlers: string[], classAnnotations = ['@RestController', '@RequestMapping("/notes")']) => [
  'package app.notes;',
  '',
  'import org.springframework.web.bind.annotation.*;',
  'import org.springframework.security.access.prepost.PreAuthorize;',
  '',
  ...classAnnotations,
  'public class NoteController {',
  '    private final NoteRepository repo;',
  '',
  '    @PreAuthorize("isAuthenticated()")',
  '    @GetMapping("/{id}")',
  '    public Note show(@PathVariable long id) {',
  '        return repo.findById(id).orElseThrow();',
  '    }',
  '',
  ...handlers,
  '}',
  '',
].join('\n');

const DELETE = [
  '    @DeleteMapping("/{id}")',
  '    public void remove(@PathVariable long id) {',
  '        repo.deleteById(id);',
  '    }',
];

describe('SpringHandlerWithoutAuthPass (pass 145, CWE-306, opt-in)', () => {
  it('emits nothing when the option is omitted', async () => {
    expect(hits(await analyze(controller(DELETE), FILE, 'java'))).toHaveLength(0);
  });

  it('respects disabledPasses when the option is on', async () => {
    const r = await analyze(controller(DELETE), FILE, 'java', { ...on, disabledPasses: [RULE] });
    expect(hits(r)).toHaveLength(0);
  });

  it('reports a @DeleteMapping handler beside a @PreAuthorize handler', async () => {
    const f = await run(controller(DELETE));
    expect(f.map((x) => x.line)).toEqual([17]);
    expect(f[0].cwe).toBe('CWE-306');
    expect(f[0].evidence).toMatchObject({ handler: 'remove', controller: 'NoteController', guardedSibling: 'show', path: '/notes/{id}' });
  });

  it('reads PUT, PATCH, RequestMapping methods, and a POST that writes; guards of several kinds', async () => {
    const code = controller([
      '    @PutMapping("/{id}") public Note put(@PathVariable long id, @RequestBody Note n) { return repo.save(n); }',
      '    @PatchMapping("/{id}") public void patch(@PathVariable long id) { repo.touch(id); }',
      '    @RequestMapping(value = "/{id}/archive", method = RequestMethod.DELETE) public void archive(@PathVariable long id) { repo.archive(id); }',
      '    @PostMapping public Note create(@RequestBody Note n) { return service.createNote(n); }',
      '    @Secured("ROLE_ADMIN") @DeleteMapping("/all") public void purge() { repo.deleteAll(); }',
      '    @RolesAllowed("ADMIN") @PostMapping("/import") public void load(@RequestBody String s) { service.addAll(s); }',
    ]);
    expect((await run(code)).map((x) => x.line)).toEqual([17, 18, 19, 20]);
  });

  it('stays quiet for a POST that writes nothing, a GET, and a RequestMapping without a method', async () => {
    const code = controller([
      '    @PostMapping("/search") public List<Note> search(@RequestBody Query q) { return repo.findAll(q.spec()); }',
      '    @GetMapping public List<Note> list() { return repo.findAll(); }',
      '    @RequestMapping("/legacy") public void legacy() { repo.deleteAll(); }',
    ]);
    expect(await run(code)).toHaveLength(0);
  });

  it('stays quiet with no guarded sibling, or when the class is guarded or public as a whole', async () => {
    expect(await run(controller(DELETE).replace('    @PreAuthorize("isAuthenticated()")\n', ''))).toHaveLength(0);
    expect(await run(controller(DELETE, ['@RestController', '@PreAuthorize("hasRole(\'USER\')")', '@RequestMapping("/notes")']))).toHaveLength(0);
    expect(await run(controller(DELETE, ['@RestController', '@PermitAll', '@RequestMapping("/notes")']))).toHaveLength(0);
  });

  it('takes permitAll and @PermitAll for public, neither reported nor a guard', async () => {
    const permitSibling = controller(DELETE).replace('@PreAuthorize("isAuthenticated()")', '@PreAuthorize("permitAll()")');
    expect(await run(permitSibling)).toHaveLength(0);
    const publicHandler = controller(['    @PermitAll', ...DELETE]);
    expect(await run(publicHandler)).toHaveLength(0);
  });

  it('stays quiet when the file configures URL security, or the handler has an unknown annotation', async () => {
    const withChain = controller(DELETE) + '\nclass Sec { SecurityFilterChain chain(HttpSecurity h) { return h.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build(); } }\n';
    expect(await run(withChain)).toHaveLength(0);
    expect(await run(controller(['    @IsOwner', ...DELETE]))).toHaveLength(0);
    expect((await run(controller(['    @ResponseStatus(HttpStatus.NO_CONTENT)', '    @Transactional', ...DELETE]))).length).toBe(1);
  });

  it('stays quiet when the handler takes or checks the caller', async () => {
    for (const [param, check] of [
      ['@PathVariable long id, Principal principal', ''],
      ['@PathVariable long id, Authentication auth', ''],
      ['@PathVariable long id, @AuthenticationPrincipal UserDetails me', ''],
      ['@PathVariable long id', '        if (!SecurityContextHolder.getContext().getAuthentication().isAuthenticated()) throw new AccessDeniedException("no");'],
      ['@PathVariable long id', '        if (!request.isUserInRole("ADMIN")) return;'],
    ]) {
      const code = controller([
        '    @DeleteMapping("/{id}")',
        `    public void remove(${param}) {`,
        ...(check ? [check] : []),
        '        repo.deleteById(id);',
        '    }',
      ]);
      expect(await run(code), param + check).toHaveLength(0);
    }
  });

  it('stays quiet for public paths and test files', async () => {
    for (const path of ['/login', '/register', '/password/reset', '/webhooks/stripe', '/public/{id}', '/oauth2/callback']) {
      const code = controller([`    @PostMapping("${path}")`, '    public void p(@RequestBody Form f) { service.save(f); }']);
      expect(await run(code), path).toHaveLength(0);
    }
    expect(await run(controller(DELETE), 'src/test/java/app/notes/NoteControllerTest.java')).toHaveLength(0);
  });

  it('scopes siblings to one controller class', async () => {
    const code = controller([]) + [
      '@RestController',
      'class OtherController {',
      '    @DeleteMapping("/other/{id}") public void remove(@PathVariable long id) { repo.deleteById(id); }',
      '}',
      '',
    ].join('\n');
    expect(await run(code)).toHaveLength(0);
  });

  // 400 pairs: the analyzer suppresses a file with more than 1,000 findings of all passes (saturated-file).
  it('stays fast on a controller of many handlers', async () => {
    const handlers: string[] = [];
    for (let i = 0; i < 400; i++) {
      handlers.push(`    @PreAuthorize("isAuthenticated()") @GetMapping("/g${i}") Note g${i}() { return repo.find(${i}); }`);
      handlers.push(`    @DeleteMapping("/d${i}") void d${i}() { repo.deleteById(${i}); }`);
    }
    const t0 = Date.now();
    const f = await run(controller(handlers));
    const ms = Date.now() - t0;
    expect(f).toHaveLength(400);
    expect(ms).toBeLessThan(30000);
  });
});
