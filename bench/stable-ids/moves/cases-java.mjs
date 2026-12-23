// Seeded move and rename cases, Java. Synthetic code written for this set;
// the format is described in cases-ts.mjs. A declaration is named
// `<file>#<Class>.<member>`, the file's own module as `<file>#`.

const P = 'src/main/java/org/example';

const HEADER = (pkg, imports = '') => `package ${pkg};\n\n${imports}`;

const JOIN_WORDS = `  public static String joinWords(List<String> words, String separator) {
    StringBuilder out = new StringBuilder();
    for (String word : words) {
      if (word == null || word.isEmpty()) continue;
      if (out.length() > 0) out.append(separator);
      out.append(word.trim());
    }
    return out.toString();
  }
`;

const PERCENTILE = `  public static double percentile(double[] values, double p) {
    if (values.length == 0) throw new IllegalArgumentException("no values");
    double[] sorted = values.clone();
    Arrays.sort(sorted);
    double rank = p / 100.0 * (sorted.length - 1);
    int low = (int) Math.floor(rank);
    int high = (int) Math.ceil(rank);
    return sorted[low] + (sorted[high] - sorted[low]) * (rank - low);
  }
`;

const CHECKSUM = `  public static int checksum(byte[] data) {
    int a = 1;
    int b = 0;
    for (byte value : data) {
      a = (a + (value & 0xff)) % 65521;
      b = (b + a) % 65521;
    }
    return (b << 16) | a;
  }
`;

const PARSE_PORT = `  public static int parsePort(String text) {
    int port;
    try {
      port = Integer.parseInt(text.trim());
    } catch (NumberFormatException e) {
      throw new IllegalArgumentException("not a port: " + text, e);
    }
    if (port < 1 || port > 65535) throw new IllegalArgumentException("port out of range: " + port);
    return port;
  }
`;

const IS_VALID_EMAIL = `  public static boolean isValidEmail(String value) {
    if (value == null) return false;
    String v = value.trim();
    if (v.isEmpty() || v.length() > 254) return false;
    int at = v.indexOf('@');
    return at > 0 && at == v.lastIndexOf('@') && v.indexOf('.', at) > at + 1;
  }
`;

const IS_VALID_PHONE = `  public static boolean isValidPhone(String value) {
    if (value == null) return false;
    String v = value.replaceAll("[\\\\s()-]", "");
    if (v.isEmpty() || v.length() > 15) return false;
    int plus = v.indexOf('+');
    return plus <= 0 && v.chars().skip(plus + 1).allMatch(Character::isDigit);
  }
`;

const MAX_OF = `  public static int maxOf(int[] values) {
    if (values.length == 0) throw new IllegalArgumentException("empty");
    int best = values[0];
    for (int i = 1; i < values.length; i++) {
      if (values[i] > best) best = values[i];
    }
    return best;
  }
`;

const MIN_OF = `  public static int minOf(int[] values) {
    if (values.length == 0) throw new IllegalArgumentException("empty");
    int best = values[0];
    for (int i = 1; i < values.length; i++) {
      if (values[i] < best) best = values[i];
    }
    return best;
  }
`;

const ACCOUNT = `public class Account {
  private final String owner;
  private long balanceCents;

  public Account(String owner, long openingCents) {
    this.owner = owner;
    this.balanceCents = openingCents;
  }

  public String getOwner() {
    return owner;
  }

  public long getBalanceCents() {
    return balanceCents;
  }

  public void withdraw(long cents) {
    if (cents <= 0) throw new IllegalArgumentException("amount must be positive");
    if (cents > balanceCents) throw new IllegalStateException("insufficient funds for " + owner);
    balanceCents -= cents;
  }
}
`;

const SHAPE = `public interface Shape {
  double area();
  double perimeter();
}
`;

const COLOR = `public enum Color {
  RED(255, 0, 0),
  GREEN(0, 255, 0),
  BLUE(0, 0, 255);

  private final int r, g, b;

  Color(int r, int g, int b) {
    this.r = r;
    this.g = g;
    this.b = b;
  }
}
`;

const EVENTS = `  public static List<String> activeNames(List<Map<String, Object>> events) {
    return events.stream()
        .filter(e -> Boolean.TRUE.equals(e.get("active")))
        .map(e -> String.valueOf(e.get("name")))
        .sorted()
        .collect(Collectors.toList());
  }
`;

const cls = (pkg, name, body, imports = '') => `${HEADER(pkg, imports)}public final class ${name} {\n${body}}\n`;
const UTIL_IMPORTS = 'import java.util.Arrays;\nimport java.util.List;\n\n';

function edit(src, ...subs) {
  let out = src;
  for (const [from, to] of subs) {
    if (!out.includes(from)) throw new Error(`cases-java: "${from}" not found`);
    out = out.replace(from, to);
  }
  return out;
}

const K = 'org.example';
const F = name => `${P}/${name}.java`;

export const cases = [
  {
    id: 'java-01', kind: 'rename', note: 'static method renamed in place',
    before: { [F('Texts')]: cls(K, 'Texts', JOIN_WORDS, UTIL_IMPORTS) },
    after: { [F('Texts')]: cls(K, 'Texts', edit(JOIN_WORDS, ['joinWords', 'joinNonEmpty']), UTIL_IMPORTS) },
    pairs: [[`${F('Texts')}#Texts.joinWords`, `${F('Texts')}#Texts.joinNonEmpty`]],
  },
  {
    id: 'java-02', kind: 'move', note: 'static method moved to another class',
    before: { [F('Texts')]: cls(K, 'Texts', JOIN_WORDS + CHECKSUM, UTIL_IMPORTS), [F('Bytes')]: cls(K, 'Bytes', '') },
    after: { [F('Texts')]: cls(K, 'Texts', JOIN_WORDS, UTIL_IMPORTS), [F('Bytes')]: cls(K, 'Bytes', CHECKSUM) },
    pairs: [[`${F('Texts')}#Texts.checksum`, `${F('Bytes')}#Bytes.checksum`]],
  },
  {
    id: 'java-03', kind: 'move-rename', note: 'static method moved to another class and renamed',
    before: { [F('Stats')]: cls(K, 'Stats', PERCENTILE + CHECKSUM, UTIL_IMPORTS), [F('Quantiles')]: cls(K, 'Quantiles', '', UTIL_IMPORTS) },
    after: {
      [F('Stats')]: cls(K, 'Stats', CHECKSUM, UTIL_IMPORTS),
      [F('Quantiles')]: cls(K, 'Quantiles', edit(PERCENTILE, ['percentile(', 'interpolated(']), UTIL_IMPORTS),
    },
    pairs: [[`${F('Stats')}#Stats.percentile`, `${F('Quantiles')}#Quantiles.interpolated`]],
  },
  {
    id: 'java-04', kind: 'rename', note: 'class renamed with its file; members come along',
    before: { [F('Account')]: HEADER(K) + ACCOUNT },
    after: { [F('Wallet')]: HEADER(K) + edit(ACCOUNT, ['class Account', 'class Wallet'], ['public Account(', 'public Wallet(']) },
    pairs: [
      [`${F('Account')}#`, `${F('Wallet')}#`],
      [`${F('Account')}#Account`, `${F('Wallet')}#Wallet`],
      [`${F('Account')}#Account.withdraw`, `${F('Wallet')}#Wallet.withdraw`],
      [`${F('Account')}#Account.getOwner`, `${F('Wallet')}#Wallet.getOwner`],
      [`${F('Account')}#Account.getBalanceCents`, `${F('Wallet')}#Wallet.getBalanceCents`],
      [`${F('Account')}#Account.owner`, `${F('Wallet')}#Wallet.owner`],
      [`${F('Account')}#Account.balanceCents`, `${F('Wallet')}#Wallet.balanceCents`],
    ],
  },
  {
    id: 'java-05', kind: 'move', note: 'class moved to another package',
    before: { [F('Account')]: HEADER(K) + ACCOUNT },
    after: { [`${P}/bank/Account.java`]: HEADER(`${K}.bank`) + ACCOUNT },
    pairs: [
      [`${F('Account')}#`, `${P}/bank/Account.java#`],
      [`${F('Account')}#Account`, `${P}/bank/Account.java#Account`],
      [`${F('Account')}#Account.withdraw`, `${P}/bank/Account.java#Account.withdraw`],
      [`${F('Account')}#Account.getOwner`, `${P}/bank/Account.java#Account.getOwner`],
    ],
  },
  {
    id: 'java-06', kind: 'signature', note: 'parameter added and used',
    before: { [F('Net')]: cls(K, 'Net', PARSE_PORT) },
    after: {
      [F('Net')]: cls(K, 'Net', edit(PARSE_PORT, ['parsePort(String text)', 'parsePort(String text, int fallback)'], ['    int port;\n', '    if (text == null) return fallback;\n    int port;\n'])),
    },
    pairs: [[`${F('Net')}#Net.parsePort`, `${F('Net')}#Net.parsePort`]],
  },
  {
    id: 'java-07', kind: 'signature', note: 'parameter type changed, body unchanged',
    before: { [F('Bytes')]: cls(K, 'Bytes', CHECKSUM) },
    after: { [F('Bytes')]: cls(K, 'Bytes', edit(CHECKSUM, ['checksum(byte[] data)', 'checksum(final byte[] data)'], ['public static int', 'public static long'])) },
    pairs: [[`${F('Bytes')}#Bytes.checksum`, `${F('Bytes')}#Bytes.checksum`]],
  },
  {
    id: 'java-08', kind: 'rename-edit', note: 'renamed; an error message reworded',
    before: { [F('Net')]: cls(K, 'Net', PARSE_PORT) },
    after: { [F('Net')]: cls(K, 'Net', edit(PARSE_PORT, ['parsePort(', 'toPort('], ['"port out of range: "', '"port must be 1-65535: "'])) },
    pairs: [[`${F('Net')}#Net.parsePort`, `${F('Net')}#Net.toPort`]],
  },
  {
    id: 'java-09', kind: 'rename-rewrite', note: 'renamed and rewritten with streams',
    before: { [F('Texts')]: cls(K, 'Texts', JOIN_WORDS, UTIL_IMPORTS) },
    after: {
      [F('Texts')]: cls(K, 'Texts', `  public static String joinTrimmed(List<String> words, String separator) {
    return words.stream()
        .filter(w -> w != null && !w.isEmpty())
        .map(String::trim)
        .collect(Collectors.joining(separator));
  }
`, UTIL_IMPORTS + 'import java.util.stream.Collectors;\n\n'),
    },
    pairs: [[`${F('Texts')}#Texts.joinWords`, `${F('Texts')}#Texts.joinTrimmed`]],
  },
  {
    id: 'java-10', kind: 'rename', note: 'getter renamed (tiny body)',
    before: { [F('Account')]: HEADER(K) + ACCOUNT },
    after: { [F('Account')]: HEADER(K) + edit(ACCOUNT, ['getOwner()', 'ownerName()']) },
    pairs: [[`${F('Account')}#Account.getOwner`, `${F('Account')}#Account.ownerName`]],
  },
  {
    id: 'java-11', kind: 'rename', note: 'two getters with one identical body shape, both renamed',
    before: {
      [F('Pair')]: HEADER(K) + `public class Pair {
  private Object value;

  public Object left() {
    return value;
  }

  public Object right() {
    return value;
  }
}
`,
    },
    after: {
      [F('Pair')]: HEADER(K) + `public class Pair {
  private Object value;

  public Object first() {
    return value;
  }

  public Object second() {
    return value;
  }
}
`,
    },
    pairs: [
      [`${F('Pair')}#Pair.left`, `${F('Pair')}#Pair.first`],
      [`${F('Pair')}#Pair.right`, `${F('Pair')}#Pair.second`],
    ],
  },
  {
    id: 'java-12', kind: 'distractor', note: 'email check removed, look-alike phone check added',
    before: { [F('Checks')]: cls(K, 'Checks', IS_VALID_EMAIL + PARSE_PORT) },
    after: { [F('Checks')]: cls(K, 'Checks', IS_VALID_PHONE + PARSE_PORT) },
    removed: [`${F('Checks')}#Checks.isValidEmail`],
    added: [`${F('Checks')}#Checks.isValidPhone`],
  },
  {
    id: 'java-13', kind: 'distractor', note: 'method removed, unrelated method added',
    before: { [F('Util')]: cls(K, 'Util', CHECKSUM + JOIN_WORDS, UTIL_IMPORTS) },
    after: { [F('Util')]: cls(K, 'Util', PERCENTILE + JOIN_WORDS, UTIL_IMPORTS) },
    removed: [`${F('Util')}#Util.checksum`],
    added: [`${F('Util')}#Util.percentile`],
  },
  {
    id: 'java-14', kind: 'rename', note: 'constant renamed',
    before: { [F('Limits')]: cls(K, 'Limits', '  public static final int MAX_RETRIES = 5;\n  public static final int PAGE_SIZE = 50;\n') },
    after: { [F('Limits')]: cls(K, 'Limits', '  public static final int MAX_ATTEMPTS = 5;\n  public static final int PAGE_SIZE = 50;\n') },
    pairs: [[`${F('Limits')}#Limits.MAX_RETRIES`, `${F('Limits')}#Limits.MAX_ATTEMPTS`]],
  },
  {
    id: 'java-15', kind: 'move', note: 'nested class pulled out to a top-level class',
    before: {
      [F('Bank')]: HEADER(K) + `public class Bank {
  public static class Ledger {
    private long total;

    public void record(long cents) {
      if (cents == 0) return;
      total += cents;
      System.out.println("recorded " + cents + " total " + total);
    }
  }
}
`,
    },
    after: {
      [F('Bank')]: HEADER(K) + 'public class Bank {\n}\n',
      [F('Ledger')]: HEADER(K) + `public class Ledger {
  private long total;

  public void record(long cents) {
    if (cents == 0) return;
    total += cents;
    System.out.println("recorded " + cents + " total " + total);
  }
}
`,
    },
    pairs: [
      [`${F('Bank')}#Bank.Ledger`, `${F('Ledger')}#Ledger`],
      [`${F('Bank')}#Bank.Ledger.record`, `${F('Ledger')}#Ledger.record`],
      [`${F('Bank')}#Bank.Ledger.total`, `${F('Ledger')}#Ledger.total`],
    ],
  },
  {
    id: 'java-16', kind: 'move-edit', note: 'instance method moved to a static helper; field reads become a parameter',
    before: { [F('Account')]: HEADER(K) + ACCOUNT, [F('Funds')]: cls(K, 'Funds', '') },
    after: {
      [F('Account')]: HEADER(K) + edit(ACCOUNT, [`  public void withdraw(long cents) {
    if (cents <= 0) throw new IllegalArgumentException("amount must be positive");
    if (cents > balanceCents) throw new IllegalStateException("insufficient funds for " + owner);
    balanceCents -= cents;
  }
`, '']),
      [F('Funds')]: cls(K, 'Funds', `  public static long withdraw(Account account, long cents) {
    if (cents <= 0) throw new IllegalArgumentException("amount must be positive");
    if (cents > account.getBalanceCents()) throw new IllegalStateException("insufficient funds for " + account.getOwner());
    return account.getBalanceCents() - cents;
  }
`),
    },
    pairs: [[`${F('Account')}#Account.withdraw`, `${F('Funds')}#Funds.withdraw`]],
  },
  {
    id: 'java-17', kind: 'rename', note: 'two methods swap names',
    before: { [F('Stats')]: cls(K, 'Stats', PERCENTILE + CHECKSUM, UTIL_IMPORTS) },
    after: {
      [F('Stats')]: cls(K, 'Stats', edit(PERCENTILE, ['percentile(', 'checksum(']) + edit(CHECKSUM, ['checksum(', 'percentile(']), UTIL_IMPORTS),
    },
    pairs: [
      [`${F('Stats')}#Stats.percentile`, `${F('Stats')}#Stats.checksum`],
      [`${F('Stats')}#Stats.checksum`, `${F('Stats')}#Stats.percentile`],
    ],
  },
  {
    id: 'java-18', kind: 'rename', note: 'interface renamed with its file',
    before: { [F('Shape')]: HEADER(K) + SHAPE },
    after: { [F('Figure')]: HEADER(K) + edit(SHAPE, ['Shape', 'Figure']) },
    pairs: [
      [`${F('Shape')}#Shape`, `${F('Figure')}#Figure`],
      [`${F('Shape')}#Shape.area`, `${F('Figure')}#Figure.area`],
      [`${F('Shape')}#Shape.perimeter`, `${F('Figure')}#Figure.perimeter`],
    ],
  },
  {
    id: 'java-19', kind: 'rename', note: 'enum renamed with its file',
    before: { [F('Color')]: HEADER(K) + COLOR },
    after: { [F('Rgb')]: HEADER(K) + edit(COLOR, ['enum Color', 'enum Rgb'], ['  Color(int', '  Rgb(int']) },
    pairs: [[`${F('Color')}#Color`, `${F('Rgb')}#Rgb`]],
  },
  {
    id: 'java-20', kind: 'rename', note: 'method with lambdas renamed',
    before: { [F('Events')]: cls(K, 'Events', EVENTS, 'import java.util.List;\nimport java.util.Map;\nimport java.util.stream.Collectors;\n\n') },
    after: { [F('Events')]: cls(K, 'Events', edit(EVENTS, ['activeNames', 'namesOfActive']), 'import java.util.List;\nimport java.util.Map;\nimport java.util.stream.Collectors;\n\n') },
    pairs: [[`${F('Events')}#Events.activeNames`, `${F('Events')}#Events.namesOfActive`]],
  },
  {
    id: 'java-21', kind: 'distractor', note: 'maxOf removed, minOf added (one operator differs)',
    before: { [F('Ints')]: cls(K, 'Ints', MAX_OF) },
    after: { [F('Ints')]: cls(K, 'Ints', MIN_OF) },
    removed: [`${F('Ints')}#Ints.maxOf`],
    added: [`${F('Ints')}#Ints.minOf`],
  },
  {
    id: 'java-22', kind: 'move-rename', note: 'class moved to another package and renamed',
    before: { [F('Account')]: HEADER(K) + ACCOUNT },
    after: {
      [`${P}/ledger/Holding.java`]: HEADER(`${K}.ledger`) + edit(ACCOUNT, ['class Account', 'class Holding'], ['public Account(', 'public Holding(']),
    },
    pairs: [
      [`${F('Account')}#Account`, `${P}/ledger/Holding.java#Holding`],
      [`${F('Account')}#Account.withdraw`, `${P}/ledger/Holding.java#Holding.withdraw`],
      [`${F('Account')}#Account.getBalanceCents`, `${P}/ledger/Holding.java#Holding.getBalanceCents`],
    ],
  },
  {
    id: 'java-23', kind: 'rename-edit', note: 'renamed; loop bound and modulus constant changed',
    before: { [F('Bytes')]: cls(K, 'Bytes', CHECKSUM) },
    after: { [F('Bytes')]: cls(K, 'Bytes', edit(CHECKSUM, ['checksum(', 'adler32('], ['% 65521;\n      b', '% MOD;\n      b'], ['(b + a) % 65521', '(b + a) % MOD'])) },
    pairs: [[`${F('Bytes')}#Bytes.checksum`, `${F('Bytes')}#Bytes.adler32`]],
  },
  {
    id: 'java-24', kind: 'rename-edit', note: 'renamed while a look-alike sibling is added',
    before: { [F('Ints')]: cls(K, 'Ints', MAX_OF) },
    after: {
      [F('Ints')]: cls(K, 'Ints', edit(MAX_OF, ['maxOf(', 'largest('], ['throw new IllegalArgumentException("empty")', 'throw new IllegalArgumentException("no values")']) + MIN_OF),
    },
    pairs: [[`${F('Ints')}#Ints.maxOf`, `${F('Ints')}#Ints.largest`]],
    added: [`${F('Ints')}#Ints.minOf`],
  },
];
