/** `mybatis_mapper_call` is decided by the statement when it can be read (mybatis-binding.ts). */
import { describe, it, expect } from 'vitest';
import { analyzeProject, isProjectResourceFile } from '../../src/index.js';

const CONTROLLER = `package app;
import javax.servlet.http.*;
import app.dao.UserMapper;
public class C {
  UserMapper userMapper;
  public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
    String q = request.getParameter("q");
    userMapper.update(q);
  }
}
`;
const mapper = (method: string, pkg = 'app.dao'): string => `package ${pkg};
import org.apache.ibatis.annotations.*;
public interface UserMapper {
  ${method}
}
`;
const xml = (body: string, namespace = 'app.dao.UserMapper'): string =>
  `<?xml version="1.0"?>\n<mapper namespace="${namespace}">\n<sql id="cols">${body.includes('FRAGMENT') ? '${order}' : 'a, b'}</sql>\n${body}\n</mapper>`;

async function reported(files: string[], resources?: Record<string, string>): Promise<number> {
  const r = await analyzeProject(
    [CONTROLLER, ...files].map((code, i) => ({ filePath: `src/F${i}.java`, code, language: 'java' as const })),
    resources ? { resources: new Map(Object.entries(resources)) } : {},
  );
  return r.files[0].analysis.taint.sinks.filter(s => s.type === 'mybatis_mapper_call').length;
}
const PLAIN = mapper('int update(@Param("q") String q);');

describe('MyBatis mapper calls', () => {
  it('drops a call whose annotation binds every value', async () => {
    expect(await reported([mapper('@Update("update t set a = #{q}") int update(@Param("q") String q);')])).toBe(0);
    expect(await reported([mapper('@Update({"update t", "set a = #{q}"}) int update(@Param("q") String q);')])).toBe(0);
  });
  it('drops a call that takes only numbers', async () => {
    expect(await reported([mapper('int update(@Param("id") long id, Integer state);')])).toBe(0);
  });
  it('drops a call whose XML statement binds every value', async () => {
    const body = '<update id="update">update t <include refid="cols"/> set a = #{q}</update><select id="other">${q}</select>';
    expect(await reported([PLAIN], { 'src/main/resources/mapper/UserMapper.xml': xml(body) })).toBe(0);
  });
  it.each([
    ['${} in the annotation', [mapper('@Update("update t set ${q}") int update(@Param("q") String q);')], undefined],
    ['SQL from a constant', [mapper('@Update(Sql.UPDATE) int update(@Param("q") String q);')], undefined],
    ['SQL from a provider', [mapper('@UpdateProvider(type = P.class, method = "sql") int update(@Param("q") String q);')], undefined],
    ['a statement nobody passed in', [PLAIN], undefined],
    ['no mapper interface', [], undefined],
    ['an interface of another package', [mapper('int update(long id);', 'lib.dao'), mapper('int update(long id);', 'lib.other')], undefined],
    ['an overloaded method', [mapper('int update(long id); int update(String q);')], undefined],
    ['${} in the XML', [PLAIN], xml('<update id="update">update t set ${q}</update>')],
    ['${} in an included fragment', [PLAIN], xml('<update id="update">update t <include refid="cols"/> <!-- FRAGMENT --></update>')],
    ['an include of another file', [PLAIN], xml('<update id="update">update t <include refid="lib.cols"/></update>')],
    ['a mapper without the statement', [PLAIN], xml('<update id="updateAll">update t set a = #{q}</update>')],
    ['the XML of another mapper', [PLAIN], xml('<update id="update">update t set a = #{q}</update>', 'app.dao.OrderMapper')],
  ])('keeps %s', async (_n, files, text) => {
    expect(await reported(files, text ? { 'src/main/resources/mapper/UserMapper.xml': text } : undefined)).toBe(1);
  });
  it('lists mapper XML as a project resource, and no other XML', () => {
    for (const p of ['src/main/resources/mapper/UserMapper.xml', 'src/main/resources/mapper/business/User.xml', 'app/UserMapper.xml', 'src\\mybatis\\a.xml']) {
      expect(isProjectResourceFile(p), p).toBe(true);
    }
    for (const p of ['src/main/webapp/WEB-INF/web.xml', 'logback.xml', 'app/mapper.xml.bak']) expect(isProjectResourceFile(p), p).toBe(false);
  });
});
