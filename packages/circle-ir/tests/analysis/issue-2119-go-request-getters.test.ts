/**
 * #2119 — Go request getters that were not taken for input: `r.PathValue`,
 * `r.UserAgent`, and the ones of gin and fiber beside `Query` and `PostForm`.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => {
  await initAnalyzer();
});

const PARAMS = {
  http: 'w http.ResponseWriter, r *http.Request',
  gin: 'c *gin.Context',
  fiber: 'c *fiber.Ctx',
};

/** A handler that binds `value` with `bind` and runs it in a shell. */
const handler = (framework: keyof typeof PARAMS, bind: string, run = 'exec.Command("sh", "-c", v).Run()'): string => `package main
import ("net/http"; "os/exec"; "strconv"; "github.com/gin-gonic/gin"; "github.com/gofiber/fiber/v2")
func Run(${PARAMS[framework]}) {
	${bind}
	${run}
}
`;

async function found(code: string): Promise<string[]> {
  const flows = (await analyze(code, 'main.go', 'go')).taint.flows ?? [];
  return flows.map(f => `${f.source_type} ${f.sink_type}`);
}

describe('#2119 Go request getters', () => {
  it.each([
    ['http', 'v := r.PathValue("c")', 'http_path'],
    ['http', 'v := r.UserAgent()', 'http_header'],
    ['gin', 'v := c.DefaultQuery("c", "d")', 'http_param'],
    ['gin', 'v, _ := c.GetQuery("c")', 'http_param'],
    ['gin', 'v := c.QueryArray("c")[0]', 'http_param'],
    ['gin', 'v := c.QueryMap("c")["a"]', 'http_param'],
    ['gin', 'v := c.DefaultPostForm("c", "d")', 'http_body'],
    ['gin', 'v, _ := c.GetPostForm("c")', 'http_body'],
    ['gin', 'v := c.PostFormArray("c")[0]', 'http_body'],
    ['gin', 'v := c.PostFormMap("c")["a"]', 'http_body'],
    ['fiber', 'v := c.Queries()["c"]', 'http_param'],
    ['fiber', 'v := c.AllParams()["c"]', 'http_path'],
    ['fiber', 'v := string(c.BodyRaw())', 'http_body'],
    ['fiber', 'v := c.GetReqHeaders()["C"][0]', 'http_header'],
  ] as const)('%s: %s', async (framework, bind, type) => {
    expect(await found(handler(framework, bind))).toEqual([`${type} command_injection`]);
  });

  it.each([
    ['gin', 'vs, _ := c.GetQueryArray("c")', 'http_param'],
    ['gin', 'vs, _ := c.GetPostFormArray("c")', 'http_body'],
  ] as const)('%s, one of several values: %s', async (framework, bind, type) => {
    expect(await found(handler(framework, bind, 'exec.Command("sh", "-c", vs[0]).Run()'))).toEqual([`${type} command_injection`]);
  });

  it.each([
    ['gin', 'vs, _ := c.GetQueryMap("c")', 'http_param'],
    ['gin', 'vs, _ := c.GetPostFormMap("c")', 'http_body'],
  ] as const)('%s, one of several named values: %s', async (framework, bind, type) => {
    expect(await found(handler(framework, bind, 'exec.Command("sh", "-c", vs["a"]).Run()'))).toEqual([`${type} command_injection`]);
  });

  it('follows a value used without a name', async () => {
    const run = (value: string): string => `exec.Command("sh", "-c", ${value}).Run()`;
    expect(await found(handler('http', '', run('r.PathValue("c")')))).toEqual(['http_path command_injection']);
    expect(await found(handler('gin', '', run('c.DefaultQuery("c", "d")')))).toEqual(['http_param command_injection']);
  });

  it('is quiet for a parsed number', async () => {
    const run = 'n, _ := strconv.Atoi(v)\n\texec.Command("sh", "-c", "sleep "+strconv.Itoa(n)).Run()';
    expect(await found(handler('http', 'v := r.PathValue("c")', run))).toEqual([]);
    expect(await found(handler('gin', 'v := c.DefaultQuery("c", "1")', run))).toEqual([]);
  });

  it('is quiet for the same names on another type', async () => {
    const code = `package main
import ("os/exec")
type Settings struct{}
func (s *Settings) PathValue(name string) string { return "ls" }
func (s *Settings) DefaultQuery(name, or string) string { return "ls" }
func run(s *Settings) {
	a := s.PathValue("c")
	exec.Command("sh", "-c", a).Run()
	b := s.DefaultQuery("c", "d")
	exec.Command("sh", "-c", b).Run()
}
`;
    expect(await found(code)).toEqual([]);
  });
});
