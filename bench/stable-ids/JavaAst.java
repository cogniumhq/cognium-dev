// Independent Java AST extractor for bench/stable-ids using JDK 17's standard
// javax.tools + com.sun.source.* Compiler Tree API (no external dependencies,
// never calls the engine).
//
// Protocol on stdin (UTF-8, byte lengths):
//   <count>\n
//   for each file:
//     <pathByteLen>\n<pathBytes><textByteLen>\n<textBytes>
//
// Output on stdout (UTF-8 JSON):
//   { "javacVersion": "...", "files": [ { "path": "...", "partial": bool, "decls": [...] }, ... ] }

import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.tools.*;
import java.io.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class JavaAst {

  static class StringSource extends SimpleJavaFileObject {
    final String code;
    StringSource(String path, String code) {
      super(URI.create("string:///" + sanitizeUri(path)), Kind.SOURCE);
      this.code = code;
    }
    @Override
    public CharSequence getCharContent(boolean ignoreEncodingErrors) {
      return code;
    }
    static String sanitizeUri(String path) {
      String p = path.replace('\\', '/');
      if (!p.endsWith(".java")) p = p + ".java";
      StringBuilder sb = new StringBuilder();
      for (int i = 0; i < p.length(); i++) {
        char c = p.charAt(i);
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
            || c == '/' || c == '.' || c == '_' || c == '-') {
          sb.append(c);
        } else {
          sb.append('_');
        }
      }
      return sb.toString();
    }
  }

  static class Decl {
    String kind;
    String subkind;
    String name;
    int parentIndex;
    int startPos;
    int endPos;
    long startLine;
    long endLine;
    long nameLine;
    int nameStart;
    int nameEnd;
    boolean container;
    boolean isStatic;
    List<int[]> innerSpans = new ArrayList<>();
    List<int[]> typeParamSpans = new ArrayList<>();
    List<ParamInfo> params = new ArrayList<>();
    int[] returnTypeSpan;
    int[] fieldTypeSpan;
  }

  static class ParamInfo {
    int start;
    int end;
    boolean varargs;
    ParamInfo(int start, int end, boolean varargs) {
      this.start = start;
      this.end = end;
      this.varargs = varargs;
    }
  }

  static int findNameOffset(String text, int searchFrom, int limit, String name) {
    if (name == null || name.isEmpty()) return -1;
    int len = Math.min(text.length(), Math.max(limit, 0));
    int i = Math.max(0, searchFrom);
    while (i < len) {
      char c = text.charAt(i);
      // Skip line comments
      if (c == '/' && i + 1 < len && text.charAt(i + 1) == '/') {
        i += 2;
        while (i < len && text.charAt(i) != '\n') i++;
        continue;
      }
      // Skip block comments
      if (c == '/' && i + 1 < len && text.charAt(i + 1) == '*') {
        i += 2;
        while (i + 1 < len && !(text.charAt(i) == '*' && text.charAt(i + 1) == '/')) i++;
        i += 2;
        continue;
      }
      // Skip string / char literals
      if (c == '"' || c == '\'') {
        char q = c;
        if (q == '"' && i + 2 < len && text.charAt(i + 1) == '"' && text.charAt(i + 2) == '"') {
          i += 3;
          while (i + 2 < len && !(text.charAt(i) == '"' && text.charAt(i + 1) == '"' && text.charAt(i + 2) == '"')) {
            if (text.charAt(i) == '\\') i += 2; else i++;
          }
          i += 3;
          continue;
        }
        i++;
        while (i < len && text.charAt(i) != q) {
          if (text.charAt(i) == '\\') i += 2; else i++;
        }
        i++;
        continue;
      }
      if (Character.isJavaIdentifierStart(c)) {
        int start = i;
        i++;
        while (i < len && Character.isJavaIdentifierPart(text.charAt(i))) i++;
        if (text.substring(start, i).equals(name)) return start;
        continue;
      }
      i++;
    }
    return -1;
  }

  static int findTopLevelChar(String text, int from, int limit, char target) {
    int len = Math.min(text.length(), Math.max(limit, 0));
    int i = Math.max(0, from);
    int paren = 0, bracket = 0, angle = 0;
    while (i < len) {
      char c = text.charAt(i);
      if (c == '/' && i + 1 < len && text.charAt(i + 1) == '/') {
        i += 2;
        while (i < len && text.charAt(i) != '\n') i++;
        continue;
      }
      if (c == '/' && i + 1 < len && text.charAt(i + 1) == '*') {
        i += 2;
        while (i + 1 < len && !(text.charAt(i) == '*' && text.charAt(i + 1) == '/')) i++;
        i += 2;
        continue;
      }
      if (c == '"' || c == '\'') {
        char q = c;
        if (q == '"' && i + 2 < len && text.charAt(i + 1) == '"' && text.charAt(i + 2) == '"') {
          i += 3;
          while (i + 2 < len && !(text.charAt(i) == '"' && text.charAt(i + 1) == '"' && text.charAt(i + 2) == '"')) {
            if (text.charAt(i) == '\\') i += 2; else i++;
          }
          i += 3;
          continue;
        }
        i++;
        while (i < len && text.charAt(i) != q) {
          if (text.charAt(i) == '\\') i += 2; else i++;
        }
        i++;
        continue;
      }
      if (c == target && paren == 0 && bracket == 0 && angle == 0) return i;
      if (c == '(') paren++;
      else if (c == ')') paren = Math.max(0, paren - 1);
      else if (c == '[') bracket++;
      else if (c == ']') bracket = Math.max(0, bracket - 1);
      else if (c == '<') angle++;
      else if (c == '>') angle = Math.max(0, angle - 1);
      i++;
    }
    return -1;
  }

  static void collectClass(ClassTree ct, int parentIdx, CompilationUnitTree cu, SourcePositions pos, LineMap lm, String text, List<Decl> out) {
    int s = (int) pos.getStartPosition(cu, ct);
    int e = (int) pos.getEndPosition(cu, ct);
    if (s < 0 || e < 0) return;

    Decl d = new Decl();
    d.kind = "type";
    switch (ct.getKind()) {
      case INTERFACE -> d.subkind = "interface";
      case ENUM -> d.subkind = "enum";
      case RECORD -> d.subkind = "record";
      case ANNOTATION_TYPE -> d.subkind = "annotation_type";
      default -> d.subkind = "class";
    }
    d.name = ct.getSimpleName().toString();
    d.parentIndex = parentIdx;
    d.startPos = s;
    d.endPos = e;
    d.startLine = lm.getLineNumber(s);
    d.endLine = lm.getLineNumber(Math.max(s, e - 1));
    d.container = true;
    d.isStatic = ct.getModifiers().getFlags().contains(javax.lang.model.element.Modifier.STATIC);

    // Search for class name after modifiers
    int modEnd = (int) pos.getEndPosition(cu, ct.getModifiers());
    int searchFrom = (modEnd > s && modEnd < e) ? modEnd : s;
    int braceOpen = findTopLevelChar(text, searchFrom, e, '{');
    int nameLimit = braceOpen > searchFrom ? braceOpen : e;
    int ns = findNameOffset(text, searchFrom, nameLimit, d.name);
    if (ns >= 0) {
      d.nameStart = ns;
      d.nameEnd = ns + d.name.length();
      d.nameLine = lm.getLineNumber(ns);
    } else {
      d.nameStart = -1;
      d.nameEnd = -1;
      d.nameLine = d.startLine;
    }

    for (TypeParameterTree tp : ct.getTypeParameters()) {
      int tps = (int) pos.getStartPosition(cu, tp);
      int tpe = (int) pos.getEndPosition(cu, tp);
      if (tps >= 0 && tpe > tps) d.typeParamSpans.add(new int[]{tps, tpe});
    }

    if (d.subkind.equals("record") && braceOpen > searchFrom) {
      int rpOpen = findTopLevelChar(text, searchFrom, braceOpen, '(');
      if (rpOpen >= 0) {
        int rpClose = findTopLevelChar(text, rpOpen + 1, braceOpen, ')');
        if (rpClose > rpOpen) d.innerSpans.add(new int[]{rpOpen + 1, rpClose});
      }
    }
    if (braceOpen >= 0 && braceOpen < e - 1) {
      int braceClose = e - 1;
      while (braceClose > braceOpen && text.charAt(braceClose) != '}') braceClose--;
      if (braceClose > braceOpen) {
        d.innerSpans.add(new int[]{braceOpen + 1, braceClose});
      }
    }

    int myIdx = out.size();
    out.add(d);

    // Detect multi-variable field declarations (multiple VariableTrees sharing the exact same startPos)
    List<? extends Tree> members = ct.getMembers();
    Map<Integer, Integer> varStartCounts = new HashMap<>();
    for (Tree m : members) {
      if (m instanceof VariableTree vt) {
        int ms = (int) pos.getStartPosition(cu, vt);
        if (ms >= 0) varStartCounts.merge(ms, 1, Integer::sum);
      }
    }

    for (Tree m : members) {
      int ms = (int) pos.getStartPosition(cu, m);
      int me = (int) pos.getEndPosition(cu, m);
      if (ms < 0 || me < 0 || me <= ms) continue; // skip synthetic nodes (e.g. default constructor, record accessors)

      if (m instanceof ClassTree nested) {
        collectClass(nested, myIdx, cu, pos, lm, text, out);
      } else if (m instanceof MethodTree mt) {
        // Skip synthetic record canonical constructors / enum values()/valueOf() whose span doesn't have a real header
        if (mt.getName().contentEquals("<init>")) {
          // Check if synthetic default constructor: javac gives synthetic constructors startPos == class startPos or empty span
          // Actually for real constructors, the class name appears inside [ms, bodyStart]
          int bodyStart = mt.getBody() != null ? (int) pos.getStartPosition(cu, mt.getBody()) : me;
          if (bodyStart < ms) bodyStart = me;
          int cnamePos = findNameOffset(text, ms, bodyStart, d.name);
          if (cnamePos < 0) continue; // synthetic constructor
          Decl md = new Decl();
          md.kind = "method";
          boolean hasParen = findTopLevelChar(text, cnamePos + d.name.length(), bodyStart, '(') >= 0;
          md.subkind = hasParen ? "constructor" : "compact_constructor";
          md.name = "constructor";
          md.parentIndex = myIdx;
          md.startPos = ms;
          md.endPos = me;
          md.startLine = lm.getLineNumber(ms);
          md.endLine = lm.getLineNumber(Math.max(ms, me - 1));
          md.nameStart = cnamePos;
          md.nameEnd = cnamePos + d.name.length();
          md.nameLine = lm.getLineNumber(cnamePos);
          md.container = false;
          md.isStatic = false;
          for (TypeParameterTree tp : mt.getTypeParameters()) {
            int tps = (int) pos.getStartPosition(cu, tp);
            int tpe = (int) pos.getEndPosition(cu, tp);
            if (tps >= 0 && tpe > tps) md.typeParamSpans.add(new int[]{tps, tpe});
          }
          if (hasParen) {
            for (VariableTree p : mt.getParameters()) {
              int ps = (int) pos.getStartPosition(cu, p.getType());
              int pe = (int) pos.getEndPosition(cu, p.getType());
              if (ps >= 0 && pe > ps) {
                boolean va = isVarargs(text, ps, (int) pos.getEndPosition(cu, p));
                md.params.add(new ParamInfo(ps, pe, va));
              }
            }
          }
          if (mt.getBody() != null) {
            int bs = (int) pos.getStartPosition(cu, mt.getBody());
            int be = (int) pos.getEndPosition(cu, mt.getBody());
            if (bs >= 0 && be > bs) md.innerSpans.add(new int[]{bs, be});
          }
          out.add(md);
        } else {
          Decl md = new Decl();
          md.kind = "method";
          md.subkind = "method";
          md.name = mt.getName().toString();
          md.parentIndex = myIdx;
          md.startPos = ms;
          md.endPos = me;
          md.startLine = lm.getLineNumber(ms);
          md.endLine = lm.getLineNumber(Math.max(ms, me - 1));
          md.container = false;
          md.isStatic = mt.getModifiers().getFlags().contains(javax.lang.model.element.Modifier.STATIC);
          for (TypeParameterTree tp : mt.getTypeParameters()) {
            int tps = (int) pos.getStartPosition(cu, tp);
            int tpe = (int) pos.getEndPosition(cu, tp);
            if (tps >= 0 && tpe > tps) md.typeParamSpans.add(new int[]{tps, tpe});
          }
          int searchStart = ms;
          if (mt.getReturnType() != null) {
            int rs = (int) pos.getStartPosition(cu, mt.getReturnType());
            int re = (int) pos.getEndPosition(cu, mt.getReturnType());
            if (rs >= 0 && re > rs) {
              md.returnTypeSpan = new int[]{rs, re};
              searchStart = re;
            }
          }
          int bodyStart = mt.getBody() != null ? (int) pos.getStartPosition(cu, mt.getBody()) : me;
          if (bodyStart < searchStart) bodyStart = me;
          int ns2 = findNameOffset(text, searchStart, bodyStart, md.name);
          if (ns2 >= 0) {
            md.nameStart = ns2;
            md.nameEnd = ns2 + md.name.length();
            md.nameLine = lm.getLineNumber(ns2);
          } else {
            md.nameStart = -1;
            md.nameEnd = -1;
            md.nameLine = md.startLine;
          }
          for (VariableTree p : mt.getParameters()) {
            int ps = (int) pos.getStartPosition(cu, p.getType());
            int pe = (int) pos.getEndPosition(cu, p.getType());
            if (ps >= 0 && pe > ps) {
              boolean va = isVarargs(text, ps, (int) pos.getEndPosition(cu, p));
              md.params.add(new ParamInfo(ps, pe, va));
            }
          }
          if (mt.getBody() != null) {
            int bs = (int) pos.getStartPosition(cu, mt.getBody());
            int be = (int) pos.getEndPosition(cu, mt.getBody());
            if (bs >= 0 && be > bs) md.innerSpans.add(new int[]{bs, be});
          } else if (mt.getDefaultValue() != null) {
            int ds = (int) pos.getStartPosition(cu, mt.getDefaultValue());
            int de = (int) pos.getEndPosition(cu, mt.getDefaultValue());
            if (ds >= 0 && de > ds) md.innerSpans.add(new int[]{ds, de});
          }
          out.add(md);
        }
      } else if (m instanceof VariableTree vt) {
        // Distinguish enum constant, record component, and regular field
        boolean isRecordComponent = d.subkind.equals("record") && braceOpen >= 0 && ms < braceOpen;
        boolean isEnumConstant = d.subkind.equals("enum") && vt.getType() == null
            || (d.subkind.equals("enum") && vt.getType() != null && pos.getStartPosition(cu, vt.getType()) < 0);
        // Also check if vt.getInitializer() is NewClassTree with null identifier (javac represents enum constants that way)
        if (!isEnumConstant && d.subkind.equals("enum")) {
          // For enum constants, javac sets type span to the same position as the constant or -1
          int ts = vt.getType() != null ? (int) pos.getStartPosition(cu, vt.getType()) : -1;
          int te = vt.getType() != null ? (int) pos.getEndPosition(cu, vt.getType()) : -1;
          if (ts < 0 || te <= ts || (ts == ms && text.substring(ts, Math.min(text.length(), ts + vt.getName().length())).equals(vt.getName().toString()))) {
            isEnumConstant = true;
          }
        }

        Decl fd = new Decl();
        fd.kind = "field";
        fd.subkind = isRecordComponent ? "record_component" : (isEnumConstant ? "enum_constant" : "field");
        fd.name = vt.getName().toString();
        fd.parentIndex = myIdx;
        fd.container = false;
        fd.isStatic = !isEnumConstant && !isRecordComponent && vt.getModifiers().getFlags().contains(javax.lang.model.element.Modifier.STATIC);

        int searchStart = ms;
        if (!isEnumConstant && vt.getType() != null) {
          int ts = (int) pos.getStartPosition(cu, vt.getType());
          int te = (int) pos.getEndPosition(cu, vt.getType());
          if (ts >= 0 && te > ts) {
            fd.fieldTypeSpan = new int[]{ts, te};
            searchStart = te;
          }
        }

        int initStart = vt.getInitializer() != null ? (int) pos.getStartPosition(cu, vt.getInitializer()) : me;
        if (initStart < searchStart) initStart = me;
        int ns2 = findNameOffset(text, searchStart, initStart, fd.name);
        if (ns2 < 0) ns2 = findNameOffset(text, ms, me, fd.name);

        boolean multi = varStartCounts.getOrDefault(ms, 0) > 1;
        if (multi && ns2 >= 0) {
          fd.startPos = ns2;
          int trimmedEnd = me;
          while (trimmedEnd > ns2 && (text.charAt(trimmedEnd - 1) == ',' || text.charAt(trimmedEnd - 1) == ';' || Character.isWhitespace(text.charAt(trimmedEnd - 1)))) {
            trimmedEnd--;
          }
          fd.endPos = trimmedEnd > ns2 ? trimmedEnd : me;
        } else {
          fd.startPos = ms;
          fd.endPos = me;
        }
        fd.startLine = lm.getLineNumber(fd.startPos);
        fd.endLine = lm.getLineNumber(Math.max(fd.startPos, fd.endPos - 1));
        if (ns2 >= 0) {
          fd.nameStart = ns2;
          fd.nameEnd = ns2 + fd.name.length();
          fd.nameLine = lm.getLineNumber(ns2);
        } else {
          fd.nameStart = -1;
          fd.nameEnd = -1;
          fd.nameLine = fd.startLine;
        }
        if (vt.getInitializer() != null && !isEnumConstant) {
          int is = (int) pos.getStartPosition(cu, vt.getInitializer());
          int ie = (int) pos.getEndPosition(cu, vt.getInitializer());
          if (is >= 0 && ie > is) fd.innerSpans.add(new int[]{is, ie});
        } else if (isEnumConstant && ns2 >= 0 && fd.endPos > ns2 + fd.name.length()) {
          fd.innerSpans.add(new int[]{ns2 + fd.name.length(), fd.endPos});
        }
        out.add(fd);
      }
      // BlockTree (static/instance initializers) and EmptyStatementTree stay in the enclosing class body.
    }
  }

  /** A nested or anonymous function (stable-labels@2): lambda, anonymous or local class, or a method of one. */
  static class Nested {
    String kind;
    String subkind;
    String name;
    String slot;
    int startPos;
    int endPos;
    long startLine;
    long endLine;
    long nameLine;
  }

  /**
   * Lambdas, anonymous classes, local classes and the methods of those
   * classes, in source order. A lambda that is the whole initializer of a
   * field of a named class is that field, not a nested function.
   */
  static class NestedScanner extends TreePathScanner<Void, Void> {
    final CompilationUnitTree cu;
    final SourcePositions pos;
    final LineMap lm;
    final String text;
    final List<Nested> out = new ArrayList<>();
    final Set<Tree> nestedClasses = Collections.newSetFromMap(new IdentityHashMap<>());

    NestedScanner(CompilationUnitTree cu, SourcePositions pos, LineMap lm, String text) {
      this.cu = cu;
      this.pos = pos;
      this.lm = lm;
      this.text = text;
    }

    Nested add(Tree t, String kind, String subkind, String name, String slot, Tree nameAt) {
      int s = (int) pos.getStartPosition(cu, t);
      int e = (int) pos.getEndPosition(cu, t);
      if (s < 0 || e <= s) return null;
      Nested n = new Nested();
      n.kind = kind;
      n.subkind = subkind;
      n.name = name;
      n.slot = slot;
      n.startPos = s;
      n.endPos = e;
      n.startLine = lm.getLineNumber(s);
      n.endLine = lm.getLineNumber(Math.max(s, e - 1));
      n.nameLine = n.startLine;
      if (nameAt != null) {
        int ns = findNameOffset(text, s, e, name);
        if (ns >= 0) n.nameLine = lm.getLineNumber(ns);
      }
      out.add(n);
      return n;
    }

    static String noSpace(String s) {
      return s.replaceAll("\\s+", "");
    }

    String src(Tree t) {
      int s = (int) pos.getStartPosition(cu, t);
      int e = (int) pos.getEndPosition(cu, t);
      return s >= 0 && e > s ? noSpace(text.substring(s, e)) : "?";
    }

    static String callee(ExpressionTree sel) {
      if (sel instanceof MemberSelectTree ms) return "." + ms.getIdentifier();
      if (sel instanceof IdentifierTree id) return id.getName().toString();
      return "<expr>";
    }

    /** The slot of a lambda or anonymous class: what it is in the code around it, without positions. */
    String slot(TreePath path, String fallback) {
      Tree child = path.getLeaf();
      TreePath pp = path.getParentPath();
      while (pp != null && (pp.getLeaf() instanceof ParenthesizedTree || pp.getLeaf() instanceof TypeCastTree)) {
        child = pp.getLeaf();
        pp = pp.getParentPath();
      }
      if (pp == null) return fallback;
      Tree p = pp.getLeaf();
      if (p instanceof MethodInvocationTree mi) {
        int i = indexOf(mi.getArguments(), child);
        if (i >= 0) return callee(mi.getMethodSelect()) + "(" + i + ")";
      } else if (p instanceof NewClassTree nc) {
        int i = indexOf(nc.getArguments(), child);
        if (i >= 0) return "new " + typeName(nc.getIdentifier()) + "(" + i + ")";
      } else if (p instanceof VariableTree vt && vt.getInitializer() == child) {
        return vt.getName() + "=";
      } else if (p instanceof AssignmentTree at && at.getExpression() == child) {
        return src(at.getVariable()) + "=";
      } else if (p instanceof ReturnTree || p instanceof LambdaExpressionTree) {
        return "<return>";
      }
      return fallback;
    }

    static int indexOf(List<? extends Tree> list, Tree t) {
      for (int i = 0; i < list.size(); i++) if (list.get(i) == t) return i;
      return -1;
    }

    static String typeName(Tree t) {
      if (t instanceof ParameterizedTypeTree pt) return typeName(pt.getType());
      if (t instanceof MemberSelectTree ms) return ms.getIdentifier().toString();
      if (t instanceof IdentifierTree id) return id.getName().toString();
      return "?";
    }

    /** A field of a named class (one the stable-labels@1 rule labels). */
    boolean isLabelledField(TreePath vp) {
      if (vp == null || !(vp.getLeaf() instanceof VariableTree)) return false;
      TreePath cp = vp.getParentPath();
      return cp != null && cp.getLeaf() instanceof ClassTree ct && !nestedClasses.contains(ct);
    }

    @Override
    public Void visitLambdaExpression(LambdaExpressionTree t, Void v) {
      TreePath pp = getCurrentPath().getParentPath();
      boolean own = pp != null && isLabelledField(pp) && ((VariableTree) pp.getLeaf()).getInitializer() == t;
      if (!own) add(t, "function", "lambda", "<lambda>", slot(getCurrentPath(), "<lambda>"), null);
      return super.visitLambdaExpression(t, v);
    }

    @Override
    public Void visitNewClass(NewClassTree t, Void v) {
      if (t.getClassBody() != null) {
        String simple = t.getIdentifier() == null || pos.getStartPosition(cu, t.getIdentifier()) < 0 ? "" : typeName(t.getIdentifier());
        String type = simple.isEmpty() || simple.equals("?") ? "<anonymous>" : "<anonymous " + simple + ">";
        add(t, "type", "anonymous", type, slot(getCurrentPath(), "<anonymous>"), null);
        nestedClasses.add(t.getClassBody());
      }
      return super.visitNewClass(t, v);
    }

    @Override
    public Void visitClass(ClassTree t, Void v) {
      TreePath pp = getCurrentPath().getParentPath();
      Tree p = pp == null ? null : pp.getLeaf();
      boolean local = p instanceof BlockTree || (p instanceof ClassTree && nestedClasses.contains(p));
      if (local && !nestedClasses.contains(t)) {
        String name = t.getSimpleName().toString();
        add(t, "type", "local", name, name, t);
        nestedClasses.add(t);
      }
      return super.visitClass(t, v);
    }

    @Override
    public Void visitMethod(MethodTree t, Void v) {
      TreePath pp = getCurrentPath().getParentPath();
      if (pp != null && pp.getLeaf() instanceof ClassTree ct && nestedClasses.contains(ct)) {
        int ms = (int) pos.getStartPosition(cu, t);
        int me = (int) pos.getEndPosition(cu, t);
        boolean ctor = t.getName().contentEquals("<init>");
        boolean real = ms >= 0 && me > ms;
        if (real && ctor) {
          // A constructor javac made up has no class name in its header.
          int bodyStart = t.getBody() != null ? (int) pos.getStartPosition(cu, t.getBody()) : me;
          real = findNameOffset(text, ms, bodyStart < ms ? me : bodyStart, ct.getSimpleName().toString()) >= 0;
        }
        if (real) {
          String name = ctor ? "constructor" : t.getName().toString();
          add(t, "method", "method", name, name, ctor ? null : t);
        }
      }
      return super.visitMethod(t, v);
    }

  }

  static boolean isVarargs(String text, int typeStart, int paramEnd) {
    int from = Math.max(0, typeStart);
    int to = Math.min(text.length(), paramEnd);
    return text.substring(from, to).contains("...");
  }

  static String parseFile(JavaCompiler compiler, String path, String text) throws IOException {
    List<Diagnostic<? extends JavaFileObject>> diags = new ArrayList<>();
    DiagnosticListener<JavaFileObject> listener = d -> {
      if (d.getKind() == Diagnostic.Kind.ERROR) diags.add(d);
    };
    StandardJavaFileManager fm = compiler.getStandardFileManager(listener, null, StandardCharsets.UTF_8);
    try {
      StringSource src = new StringSource(path, text);
      JavacTask task = (JavacTask) compiler.getTask(
          new StringWriter(), fm, listener,
          List.of("-proc:none", "--release", "17"),
          null, List.of(src));
      Iterable<? extends CompilationUnitTree> cus = task.parse();
      Trees trees = Trees.instance(task);
      SourcePositions pos = trees.getSourcePositions();

      List<Decl> decls = new ArrayList<>();
      for (CompilationUnitTree cu : cus) {
        LineMap lm = cu.getLineMap();
        Decl fileDecl = new Decl();
        fileDecl.kind = "module";
        fileDecl.subkind = "file";
        fileDecl.name = "";
        fileDecl.parentIndex = -1;
        fileDecl.startPos = 0;
        fileDecl.endPos = text.length();
        fileDecl.startLine = 1;
        fileDecl.endLine = text.isEmpty() ? 1 : lm.getLineNumber(text.length() - 1);
        fileDecl.nameLine = 1;
        fileDecl.nameStart = -1;
        fileDecl.nameEnd = -1;
        fileDecl.container = true;
        fileDecl.innerSpans.add(new int[]{0, text.length()});
        decls.add(fileDecl);

        for (Tree td : cu.getTypeDecls()) {
          if (td instanceof ClassTree ct) {
            collectClass(ct, 0, cu, pos, lm, text, decls);
          }
        }
      }

      List<Nested> nested = new ArrayList<>();
      for (CompilationUnitTree cu : cus) {
        NestedScanner ns = new NestedScanner(cu, pos, cu.getLineMap(), text);
        ns.scan(cu, null);
        nested.addAll(ns.out);
      }

      boolean partial = !diags.isEmpty();
      StringBuilder sb = new StringBuilder();
      sb.append("{\"path\":").append(jstr(path))
        .append(",\"partial\":").append(partial)
        .append(",\"decls\":[");
      for (int i = 0; i < decls.size(); i++) {
        if (i > 0) sb.append(',');
        appendDecl(sb, decls.get(i));
      }
      sb.append("],\"nested\":[");
      for (int i = 0; i < nested.size(); i++) {
        if (i > 0) sb.append(',');
        Nested n = nested.get(i);
        sb.append("{\"kind\":").append(jstr(n.kind))
          .append(",\"subkind\":").append(jstr(n.subkind))
          .append(",\"name\":").append(jstr(n.name))
          .append(",\"slot\":").append(jstr(n.slot))
          .append(",\"startPos\":").append(n.startPos)
          .append(",\"endPos\":").append(n.endPos)
          .append(",\"startLine\":").append(n.startLine)
          .append(",\"endLine\":").append(n.endLine)
          .append(",\"nameLine\":").append(n.nameLine)
          .append('}');
      }
      sb.append("]}");
      return sb.toString();
    } finally {
      fm.close();
    }
  }

  static void appendDecl(StringBuilder sb, Decl d) {
    sb.append("{\"kind\":").append(jstr(d.kind))
      .append(",\"subkind\":").append(jstr(d.subkind))
      .append(",\"name\":").append(jstr(d.name))
      .append(",\"parentIndex\":").append(d.parentIndex)
      .append(",\"startPos\":").append(d.startPos)
      .append(",\"endPos\":").append(d.endPos)
      .append(",\"startLine\":").append(d.startLine)
      .append(",\"endLine\":").append(d.endLine)
      .append(",\"nameLine\":").append(d.nameLine)
      .append(",\"nameStart\":").append(d.nameStart)
      .append(",\"nameEnd\":").append(d.nameEnd)
      .append(",\"container\":").append(d.container)
      .append(",\"isStatic\":").append(d.isStatic)
      .append(",\"innerSpans\":[");
    for (int i = 0; i < d.innerSpans.size(); i++) {
      if (i > 0) sb.append(',');
      sb.append('[').append(d.innerSpans.get(i)[0]).append(',').append(d.innerSpans.get(i)[1]).append(']');
    }
    sb.append("],\"typeParamSpans\":[");
    for (int i = 0; i < d.typeParamSpans.size(); i++) {
      if (i > 0) sb.append(',');
      sb.append('[').append(d.typeParamSpans.get(i)[0]).append(',').append(d.typeParamSpans.get(i)[1]).append(']');
    }
    sb.append("],\"params\":[");
    for (int i = 0; i < d.params.size(); i++) {
      if (i > 0) sb.append(',');
      ParamInfo p = d.params.get(i);
      sb.append("{\"start\":").append(p.start).append(",\"end\":").append(p.end).append(",\"varargs\":").append(p.varargs).append('}');
    }
    sb.append("],\"returnTypeSpan\":");
    if (d.returnTypeSpan == null) sb.append("null");
    else sb.append('[').append(d.returnTypeSpan[0]).append(',').append(d.returnTypeSpan[1]).append(']');
    sb.append(",\"fieldTypeSpan\":");
    if (d.fieldTypeSpan == null) sb.append("null");
    else sb.append('[').append(d.fieldTypeSpan[0]).append(',').append(d.fieldTypeSpan[1]).append(']');
    sb.append('}');
  }

  static String jstr(String s) {
    StringBuilder sb = new StringBuilder(s.length() + 2);
    sb.append('"');
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      switch (c) {
        case '"' -> sb.append("\\\"");
        case '\\' -> sb.append("\\\\");
        case '\b' -> sb.append("\\b");
        case '\f' -> sb.append("\\f");
        case '\n' -> sb.append("\\n");
        case '\r' -> sb.append("\\r");
        case '\t' -> sb.append("\\t");
        default -> {
          if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
          else sb.append(c);
        }
      }
    }
    sb.append('"');
    return sb.toString();
  }

  static String readLine(InputStream in) throws IOException {
    ByteArrayOutputStream buf = new ByteArrayOutputStream();
    int b;
    while ((b = in.read()) != -1) {
      if (b == '\n') break;
      if (b != '\r') buf.write(b);
    }
    if (b == -1 && buf.size() == 0) return null;
    return buf.toString(StandardCharsets.UTF_8);
  }

  static String readExact(InputStream in, int len) throws IOException {
    byte[] bytes = in.readNBytes(len);
    if (bytes.length != len) throw new EOFException("Expected " + len + " bytes, got " + bytes.length);
    return new String(bytes, StandardCharsets.UTF_8);
  }

  public static void main(String[] args) throws Exception {
    JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    if (compiler == null) {
      System.err.println("No system Java compiler (JDK 17+ required)");
      System.exit(1);
    }
    String version = System.getProperty("java.version", "unknown");
    if (args.length > 0 && args[0].equals("--version")) {
      System.out.println(version);
      return;
    }
    BufferedInputStream in = new BufferedInputStream(System.in);
    String countLine = readLine(in);
    if (countLine == null) return;
    int count = Integer.parseInt(countLine.trim());

    StringBuilder out = new StringBuilder();
    out.append("{\"javacVersion\":").append(jstr(version)).append(",\"files\":[");
    for (int i = 0; i < count; i++) {
      if (i > 0) out.append(',');
      int pathLen = Integer.parseInt(readLine(in).trim());
      String path = readExact(in, pathLen);
      int textLen = Integer.parseInt(readLine(in).trim());
      String text = readExact(in, textLen);
      out.append(parseFile(compiler, path, text));
    }
    out.append("]}\n");
    System.out.write(out.toString().getBytes(StandardCharsets.UTF_8));
    System.out.flush();
  }
}

