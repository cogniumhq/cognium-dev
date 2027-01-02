/**
 * Bash: can a tainted word of a command start another command?
 *
 * `mkdir -p "$dir"` hands `$dir` to `mkdir` as one argument, whatever is in it:
 * inside double quotes the shell neither splits it nor reads it as code. It is
 * a command injection only when
 *
 *  - it is not quoted: the value is split into words of its own;
 *  - the command runs the text it is given: `eval`, `sh -c`, `ssh host "…"`,
 *    `find -exec`, `xargs`;
 *  - it can be the name of the command: `sudo "$x"`, `env "$x"`;
 *  - it can be read as an option, and the command has one that runs a program
 *    (`tar "--to-command=…"`) or is not known to have none.
 *
 * The last one takes somebody else's value: whoever runs the script can pass
 * any option already. The same goes for `"$@"`: `exec "$@"` at the end of an
 * entrypoint, `"$0" "$@"` and `manage.py run "$@"` hand on the script's own
 * arguments, and start what its caller names.
 */
import type { CallInfo, TaintFlowInfo, TaintSink, TaintSource } from '../types/index.js';
import type { BashOperatorValues } from './bash-operator-value.js';

const SHELLS: ReadonlySet<string> = new Set(['sh', 'bash', 'zsh', 'ksh', 'dash', 'ash', 'fish', 'csh', 'tcsh', 'mksh', 'pwsh']);
const INTERPRETER_RE = /^(?:python|pypy|perl|ruby|node|nodejs|php|deno|bun|lua|tclsh|Rscript|osascript|groovy|jshell)[\d.]*$/;

/** They run the text they are given, here or on another machine. */
const RUN_THEIR_TEXT: ReadonlySet<string> = new Set([
  'eval', 'source', '.', 'su', 'sg', 'ssh', 'mosh', 'autossh', 'sshpass', 'xargs', 'parallel', 'watch', 'trap', 'at', 'batch', 'crontab',
  'script', 'expect', 'screen', 'tmux', 'entr', 'alias', 'complete', 'compgen', 'bind', 'enable', 'hash', 'let', 'unset', 'osascript',
  'xterm', 'systemd-run', 'start-stop-daemon', 'runuser', 'machinectl', 'gdb', 'socat',
  'ansible', 'mongosh', 'mongo', 'pssh', 'pdsh', 'clush',
]);

/** They run the command in their arguments: how many words of their own come first (options left out), the command counted in. */
const WRAPPERS: ReadonlyMap<string, number> = new Map([
  ...['exec', 'command', 'builtin', 'sudo', 'doas', 'env', 'nohup', 'nice', 'ionice', 'time', 'setsid', 'stdbuf', 'strace', 'ltrace', 'setpriv',
    'unshare', 'nsenter', 'tini', 'dumb-init', 'catchsegv', 'xvfb-run', 'fakeroot', 'caffeinate', 'busybox', 'npx', 'pnpx', 'uvx', 'bunx'].map(n => [n, 1] as const),
  ...['timeout', 'gtimeout', 'su-exec', 'gosu', 'setuidgid', 's6-setuidgid', 'chroot', 'flock', 'chrt', 'taskset'].map(n => [n, 2] as const),
]);
const CONTAINER_TOOLS: ReadonlySet<string> = new Set(['docker', 'podman', 'nerdctl', 'kubectl', 'oc', 'docker-compose', 'podman-compose', 'lxc', 'incus']);
const RUNS_IN_CONTAINER: ReadonlySet<string> = new Set(['run', 'exec', 'create', 'debug']);

/** Options of theirs that take no word of their own. */
const CONTAINER_FLAGS: ReadonlySet<string> = new Set(['--rm', '--no-deps', '--detach', '--interactive', '--tty', '-d', '-i', '-t', '-T', '-it', '-ti', '-dit']);

/** No option of theirs starts a program. */
const NO_COMMAND_OPTIONS: ReadonlySet<string> = new Set([
  'cd', 'pushd', 'popd', 'mkdir', 'rmdir', 'touch', 'ls', 'cat', 'tac', 'head', 'tail', 'wc', 'cut', 'tr', 'cp', 'mv', 'rm', 'ln', 'chmod', 'chown',
  'chgrp', 'basename', 'dirname', 'realpath', 'readlink', 'stat', 'file', 'du', 'df', 'sleep', 'kill', 'pkill', 'pgrep', 'seq', 'date', 'expr',
  'cmp', 'comm', 'paste', 'join', 'fold', 'grep', 'egrep', 'fgrep', 'fmt', 'nl', 'rev', 'tee', 'uniq', 'shuf', 'truncate', 'dd', 'md5sum', 'sha1sum', 'sha256sum', 'sha512sum',
  'b2sum', 'cksum', 'shasum', 'base64', 'base32', 'xxd', 'od', 'id', 'getent', 'hostname', 'ping', 'ping6', 'dig', 'host', 'nslookup', 'whois',
  'curl', 'jq', 'logger', 'gzip', 'gunzip', 'bzip2', 'xz', 'zstd', 'useradd', 'groupadd', 'usermod', 'userdel', 'groupdel', 'exit', 'return',
]);

/** Subcommands of git that start no program an option names. */
const GIT_SUBCOMMANDS: ReadonlySet<string> = new Set([
  'show', 'log', 'diff-tree', 'diff-index', 'diff-files', 'rev-parse', 'rev-list', 'cat-file', 'ls-files', 'ls-tree', 'merge-base', 'status', 'add',
  'rm', 'mv', 'commit', 'tag', 'branch', 'checkout', 'switch', 'restore', 'reset', 'describe', 'name-rev', 'show-ref', 'update-ref', 'symbolic-ref',
  'hash-object', 'check-ignore', 'init', 'cherry', 'shortlog', 'stash', 'worktree',
]);

/** Options of an ordinary command can run a program: the word after one of them, or a word that starts with one. */
const OPTIONS_RUN_PROGRAMS: ReadonlySet<string> = new Set([
  'tar', 'bsdtar', 'gtar', 'rsync', 'scp', 'sftp', 'zip', 'sort', 'split', 'man', 'vim', 'vi', 'ex', 'ed', 'less', 'more', 'nmap', 'tcpdump', 'make',
  'gmake', 'ninja', 'nc', 'ncat', 'sed', 'gsed', 'git', 'hg', 'svn', 'wget', 'ip', 'cpio', 'install', 'pg_dump', 'dmsetup', 'openvpn', 'gcc', 'go', 'cargo', 'mvn', 'gradle',
]);
/** They have such an option (`rg --pre`, `ag --pager`), or hand their words to another command. `grep` itself has none. */
const GREPS: ReadonlySet<string> = new Set(['zgrep', 'rg', 'ag', 'ack']);

/** The word after such an option is code or a command, for a program that is not known otherwise: `vagrant ssh -c "…"`. */
const CODE_OPTION_RE = /^--?(?:c|e|a|x|eval|execute|exec|expr|expression|command|cmd|commands|run|shell|script|parameters|args|cli-input-json)$/i;
/** The same with the text in the word itself: `"--command=ls $x"`. */
const CODE_IN_WORD_RE = /^--(?:eval|execute|exec|expr|expression|command|cmd|commands|run|shell|script|parameters|args)=/i;
/** `vagrant ssh box "…"`, `aws ssm …`: a subcommand that hands text to a shell. */
const RUNNING_SUBCOMMANDS: ReadonlySet<string> = new Set(['ssh', 'ssm', 'exec', 'shell', 'eval', 'rsh', 'sh', 'bash']);

/** A function of another file by such a name may well run the text it gets. */
const NAMED_AS_RUNNER_RE = /(?:^|[._:-])(?:run|exec|execute|eval|cmd|command|sh|shell|try|retry|do|sudo|as_root|with)(?:$|[._:-])|(?:^|_)(?:run|exec)/i;

const ALL_ARGUMENTS_RE = /^"\$(?:@|\{@(?::[^}"]*)?\})"$/;
const isLiteral = (word: string): boolean => !/[$`]/.test(word);

/** The simple-command name forwards the script's own arguments (`"$@"`, `$@`). */
export function bashCommandWordForwardsAllArguments(word: string): boolean {
  return ALL_ARGUMENTS_RE.test(word.trim());
}

/** Positional or named expansions in a simple-command name (`"$1"`, `$tool`). */
export function bashVariablesInCommandWord(word: string): string[] {
  const trimmed = word.trim();
  if (trimmed.startsWith("'") && trimmed.endsWith("'")) return [];
  const inner = trimmed.startsWith('"') && trimmed.endsWith('"') ? trimmed.slice(1, -1) : trimmed;
  const withoutEscapedDollars = inner.replace(/\\\$/g, '');
  const vars: string[] = [];
  for (const m of withoutEscapedDollars.matchAll(/\$\{([A-Za-z_]\w*|\d+|@|\*)\}|\$(\d+|@|\*|[A-Za-z_]\w*)/g)) {
    const v = m[1] ?? m[2];
    if (v !== undefined) vars.push(v);
  }
  return vars;
}
const unquoted = (word: string): string => word.replace(/^(["'])(.*)\1$/s, '$2');
const isOption = (word: string): boolean => /^["']?[-+]/.test(word);
const programName = (word: string): string => unquoted(word).replace(/^\\/, '').split('/').pop()!;

const runsText = (name: string): boolean => RUN_THEIR_TEXT.has(name) || SHELLS.has(name) || INTERPRETER_RE.test(name);

type Command =
  /** The word is, or may be, the command's own name. */
  | { kind: 'name' }
  | { kind: 'unknown' }
  | { kind: 'program'; name: string; before: string[] };

/** The program that gets the word at `at`, with `sudo`, `env`, `docker exec …` taken off. */
function commandAround(method: string, words: readonly string[], at: number): Command {
  if (/^["']?\$\{?0\}?["']?$/.test(method)) return { kind: 'program', name: './self', before: words.slice(0, at) };
  let name = method;
  let from = 0;
  let contained = false;
  for (;;) {
    if (!isLiteral(name)) return { kind: 'unknown' };
    name = programName(name);
    let own = WRAPPERS.get(name);
    if (CONTAINER_TOOLS.has(name)) {
      const inside = words.slice(from, at).findIndex(w => RUNS_IN_CONTAINER.has(w));
      if (inside < 0) return { kind: 'program', name, before: words.slice(from, at) };
      // `docker run`: the image and the command.
      from += inside + 1;
      own = 2;
      contained = true;
    }
    if (own === undefined) return { kind: 'program', name, before: words.slice(from, at) };
    let next: string | undefined;
    for (; from < at; from++) {
      const w = words[from]!;
      if (isOption(w) || /^\w+=/.test(w)) continue;
      // `-u bob`: a word after an option may belong to it.
      if (from > 0 && isOption(words[from - 1]!) && words[from - 1] !== '--' && !(contained && CONTAINER_FLAGS.has(words[from - 1]!))) {
        if (runsText(programName(w))) return { kind: 'unknown' };
        continue;
      }
      if (--own === 0) {
        next = w;
        from++;
        break;
      }
    }
    if (next === undefined) return { kind: 'name' };
    if (/^["']?\$\{?0\}?["']?$/.test(next)) return { kind: 'program', name: './self', before: words.slice(from, at) };
    name = next;
  }
}

/** `python3 manage.py run "$x"`, `bash build.sh "$x"`: the word goes to a script that is named before it. */
function followsScript(name: string, before: readonly string[]): boolean {
  const code = SHELLS.has(name) ? /^["']?-\w*c/ : /^["']?-(?:\w*[ceEpr]|-(?:eval|print|exec|command|run|require|import)\b)/;
  for (let i = 0; i < before.length; i++) {
    const w = before[i]!;
    if (w === '-m' && !SHELLS.has(name)) return i + 1 < before.length && isLiteral(before[i + 1]!);
    if (code.test(w)) return false;
    if (isOption(w)) continue;
    if (i > 0 && isOption(before[i - 1]!)) continue;
    return isLiteral(w);
  }
  return false;
}

/** Is the word after `before` the program of `sed`: the one after `-e`, or the first that is no option? */
function isSedProgram(before: readonly string[]): boolean {
  const previous = before[before.length - 1] ?? '';
  if (/^(?:-\w*e|--expression)$/.test(previous)) return true;
  // `-i ''`: no suffix for the copy.
  return before.every((w, i) => isOption(w) ? !/^(?:-[a-zA-Z]*[ef]|--(?:expression|file)(?:=.*)?)$/.test(w) : /^(?:''|"")$/.test(w) && before[i - 1] === '-i');
}

/** Can the word at `at` of `call`, which holds a tainted value, start no other command? */
export function bashWordStartsNothing(call: CallInfo, at: number, values: () => BashOperatorValues): boolean {
  const words = call.arguments.map(a => a.expression.trim());
  const word = words[at];
  if (word === undefined || word.length < 2 || !word.startsWith('"') || !word.endsWith('"')) return false;
  const fn = call.in_method;
  const theirs = (): boolean => values().isTheirs(word, fn);
  const command = commandAround(call.method_name, words, at);

  if (ALL_ARGUMENTS_RE.test(word)) {
    const own = programName(call.method_name);
    const ran = [own, ...words.slice(0, at).filter(isLiteral).map(programName)];
    if (ran.some(n => RUN_THEIR_TEXT.has(n) || n === 'find')) return false;
    if (ran.some(n => SHELLS.has(n) || INTERPRETER_RE.test(n)) && words.slice(0, at).some(w => /^["']?-\w*[ce]/.test(w))) return false;
    return theirs();
  }
  if (command.kind !== 'program') return false;
  const { name, before } = command;
  const body = word.slice(1, -1);
  const mayBeOption = /^[$`-]/.test(body) && !before.includes('--');
  const several = /\$\{?\w*(?:\[@\]|@)/.test(body);
  const previous = before[before.length - 1];

  if (/^(?:g?sed|[gmn]?awk)$/.test(name)) {
    // The program of `sed` or `awk` can start commands. A file named after it is no part of the program.
    const program = before.findIndex((w, i) => /^'/.test(w) && !/^-(?:v|F|f|i)$/.test(before[i - 1] ?? ''));
    if (program >= 0 && !before.some(w => /^-\w*f/.test(w)) && !/^-(?:e|v|f)$/.test(previous ?? '')) return !mayBeOption || !name.endsWith('sed') || theirs();
    // The whole program is the argument: whoever passes it writes the commands.
    if (name.endsWith('sed') && isSedProgram(before) && values().isWholeArgument(word, fn)) return false;
    return name.endsWith('sed') && theirs();
  }
  if (name === 'find') return before.length === 0 && !several;
  if (RUN_THEIR_TEXT.has(name)) return false;
  if (SHELLS.has(name) || INTERPRETER_RE.test(name)) return !several && followsScript(name, before);
  if (NO_COMMAND_OPTIONS.has(name)) return true;
  if (GREPS.has(name)) return !mayBeOption || /^(?:-e|--regexp|-f|--file)$/.test(previous ?? '');
  if (name === 'git') {
    const sub = before.find((w, i) => !isOption(w) && before[i - 1] !== '-C');
    if (before.some(w => /^(?:-c$|--config-env|--exec-path)/.test(w))) return false;
    if (sub !== undefined && GIT_SUBCOMMANDS.has(sub)) return true;
    // `"$x"` in place of the subcommand may name an alias.
    if (sub === undefined && !theirs()) return false;
  }
  if (OPTIONS_RUN_PROGRAMS.has(name)) return (!mayBeOption && !(previous !== undefined && isOption(previous)) && !body.includes('=')) || theirs();
  if (NAMED_AS_RUNNER_RE.test(name) && name !== './self') return false;
  if (name !== './self' && (CODE_IN_WORD_RE.test(body) || (previous !== undefined && CODE_OPTION_RE.test(previous))
    || before.some(w => RUNNING_SUBCOMMANDS.has(w)))) return false;
  return !mayBeOption || theirs();
}

/**
 * A source that is what the command at the sink gives back: `key=$(cat "$f")`,
 * `ip=$(curl http://…)`. The command has read its arguments before it writes
 * anything. A loop that hands the value to the next round
 * (`page=$(curl "$url"); url=$(jq -r .next <<< "$page")`) is left. A line has one flow from it, so a flow
 * that names the output stands for the argument too: `curl "$1"` keeps it, as a
 * flow of `$1`.
 */
export function bashDropOwnOutputFlows(
  flows: TaintFlowInfo[], sources: readonly TaintSource[], sinks: readonly TaintSink[], calls: readonly CallInfo[],
  code: string, values: () => BashOperatorValues,
): TaintFlowInfo[] {
  const sameLine = flows.filter(f => f.source_line === f.sink_line);
  if (sameLine.length === 0) return flows;
  const lines = new Set(sameLine.map(f => f.sink_line));
  const rows = code.split('\n');
  const at = <T>(items: readonly T[], line: (item: T) => number): Map<number, T[]> => {
    const map = new Map<number, T[]>();
    for (const i of items) {
      if (!lines.has(line(i))) continue;
      const there = map.get(line(i));
      if (there) there.push(i);
      else map.set(line(i), [i]);
    }
    return map;
  };
  const sourcesAt = at(sources, s => s.line);
  const sinksAt = at(sinks, s => s.line);
  const callsAt = at(calls, c => c.location.line);
  return flows.flatMap(f => {
    if (f.source_line !== f.sink_line) return [f];
    const from = (sourcesAt.get(f.source_line) ?? []).filter(s => s.type === f.source_type);
    const to = (sinksAt.get(f.sink_line) ?? []).filter(s => s.type === f.sink_type);
    if (from.length === 0 || to.length === 0) return [f];
    let argument: TaintSource | undefined;
    const own = to.every(sink => {
      const made = (callsAt.get(sink.line) ?? []).filter(c => c.method_name === sink.method);
      if (made.length !== 1) return false;
      const words = made[0]!.arguments.map(a => a.expression).join(' ');
      const readHere = (name: string | undefined): boolean =>
        name !== undefined && new RegExp(`\\$\\{?${name.replace(/\W/g, '\\$&')}(?!\\w)`).test(words);
      argument ??= (sourcesAt.get(sink.line) ?? []).find(s => s.type !== f.source_type && readHere(s.variable));
      return from.every(s => {
        const m = /^(?:(\w+)=\$\()?(\w+)(?: \.\.\.\)|\(\))/.exec(s.location ?? '');
        if (m === null || m[2] !== sink.method) return false;
        const row = rows[sink.line - 1] ?? '';
        const written = [m[1] ?? s.variable, ...[...row.matchAll(/(?<![\w-])(\w+)=["']?(?:\$\(|`)/g)].map(a => a[1])];
        return !/\bread\b/.test(row) && !written.some(n => n !== undefined && values().readsName(words, made[0]!.in_method, n));
      });
    });
    if (!own) return [f];
    return argument ? [{ ...f, source_type: argument.type }] : [];
  });
}
