/**
 * Bash: a quoted word of an ordinary command starts no other command, and
 * `exec "$@"` hands on the script's own arguments. What the shell or a command
 * can still run stays reported.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, generateFindings, initAnalyzer } from '../../src/index.js';

beforeAll(async () => {
  await initAnalyzer();
});

const ran = async (...rows: string[]) => {
  const r = await analyze(['#!/bin/bash', ...rows].join('\n') + '\n', 'job.sh', 'bash');
  return r.taint.sinks.filter(s => s.type === 'command_injection').map(s => s.method);
};
/** `$x` comes from the request of a CGI program, from a prompt or from the arguments. */
const REQUEST = 'x="$QUERY_STRING"';
const PROMPT = 'read -r -p "Folder: " x';
const ARGUMENT = 'x="$1"';

describe('Bash: a tainted word that starts no command', () => {
  it.each([
    ['exec "$@"'],
    ['exec su-exec "$APP_UID:$APP_GID" "$0" "$@"'],
    ['sudo -u app "$0" "$@"'],
    ['python3 manage.py work "$@"'],
    ['exec java -jar /app.jar "$@"'],
    ['set -- server "$@"\nexec "$@"'],
  ])('the script hands on its own arguments: %s', async row => {
    expect(await ran(row)).toEqual([]);
  });

  it.each([
    ['mkdir -p "$x"'],
    ['cd "$x"'],
    ['sudo mkdir -p "$x"'],
    ['sudo -u bob rm -rf "$x"'],
    ['git show "$x"'],
    ['sha=$(git diff-tree --name-only -r "${x}")'],
    ['fail "unknown target: $x"'],
    ['bash build.sh "$x"'],
    ['python3 -m tool "$x"'],
    ["awk '{ print }' \"$x\""],
    ['find "$x" -name "*.log"'],
  ])('a quoted argument, whoever gives the value: %s', async row => {
    expect(await ran(REQUEST, row)).toEqual([]);
    expect(await ran(ARGUMENT, row)).toEqual([]);
  });

  it.each([
    ['sed -i "s/8000/$x/" app.conf'],
    ['tar czf "$x" /srv'],
    ['deploy "$x"'],
    ['git clone "$x"'],
    ['docker compose run --rm app migrate --name "$x"'],
  ])('one that only its own user can turn against them: %s', async row => {
    expect(await ran(ARGUMENT, row)).toEqual([]);
    expect(await ran(PROMPT, row)).toEqual([]);
    expect(await ran(REQUEST, row)).not.toEqual([]);
  });

  it('a value that went through a function of the script', async () => {
    expect(await ran('ask() {', '  read -r -p "$1 [$2]: " answer', '  if [[ -z $answer ]]; then result=$2; else result=$answer; fi', '}',
      'ask "Port" "8000"', 'PORT=$result', 'sed -i "s/8000/$PORT/" app.conf')).toEqual([]);
  });

  it('what the machine tells about itself', async () => {
    expect(await ran('zone=$(timedatectl show -p Timezone --value)', 'x="$1$zone"', 'sed -i "s/UTC/$x/" app.conf')).toEqual([]);
    expect(await ran('x=$(cat /etc/TZ)', 'sed -i "s/UTC/$x/" app.conf')).toEqual([]);
    expect(await ran('x=$(cat upload.txt)', 'sed -i "s/UTC/$x/" app.conf')).not.toEqual([]);
    expect(await ran('x=$(cat /etc/TZ; curl -s https://example.com/v)', 'sed -i "s/UTC/$x/" app.conf')).not.toEqual([]);
    expect(await ran('x="$1$(git log -1 --format=%s)"', 'sed -i "s/UTC/$x/" app.conf')).not.toEqual([]);
  });

  it('a function whose name holds a dot or a colon has its own arguments', async () => {
    const r = await analyze('#!/bin/bash\napp.install() {\n  setup $1\n}\nlog::info() {\n  setup $1\n}\napp.install a\nlog::info b\n', 'job.sh', 'bash');
    expect(r.taint.sources).toEqual([]);
  });
});

describe('Bash: still a command injection', () => {
  it.each([
    ['eval', 'eval "$x"'],
    ['sh -c', 'sh -c "$x"'],
    ['bash -c after exec', 'exec bash -c "$x"'],
    ['bash -lc', 'bash -lc "build $x"'],
    ['su -c', 'su app -c "run $x"'],
    ['ssh', 'ssh host "ls $x"'],
    ['sudo sh -c', 'sudo sh -c "ls $x"'],
    ['sudo -H bash -c', 'sudo -H bash -c "ls $x"'],
    ['docker exec sh -c', 'docker exec app sh -c "ls $x"'],
    ['xargs sh -c', 'ls | xargs sh -c "x $x"'],
    ['find -exec sh -c', 'find . -exec sh -c "x $x" \\;'],
    ['python -c', 'python3 -c "print($x)"'],
    ['perl -e', 'perl -we "print $x"'],
    ['the script an interpreter runs', 'python3 "$x"'],
    ['the command after sudo', 'sudo "$x"'],
    ['the command after sudo -u', 'sudo -u bob "$x"'],
    ['the command after timeout', 'timeout 5 "$x"'],
    ['the command in a container', 'docker run --rm -u root image "$x"'],
    ['the command of exec', 'exec "$x"'],
    ['not quoted', 'mkdir -p $x'],
    ['not quoted, after exec', 'exec $x'],
    ['not quoted, for a script', 'bash build.sh $x'],
    ['a function of another file that runs its text', 'run_cmd "ls $x"'],
    ['git with a setting', 'git -c "$x" show HEAD'],
    ['an awk program', 'awk "{ print $x }" f'],
    ['ansible', 'ansible all -m shell -a "rm -rf /srv/$x"'],
    ['vagrant ssh', 'vagrant ssh -c "ls /srv/$x"'],
    ['gcloud ssh', 'gcloud compute ssh vm --command "ls /srv/$x"'],
    ['gcloud ssh, in one word', 'gcloud compute ssh vm "--command=ls /srv/$x"'],
    ['aws ssm', 'aws ssm send-command --document-name AWS-RunShellScript --parameters "commands=ls /srv/$x"'],
    ['mongosh --eval', "mongosh --eval \"db.users.find({n:'$x'})\""],
    ['an unknown program after --eval', 'dbtool --eval "drop $x"'],
  ])('%s', async (_, row) => {
    for (const from of [REQUEST, ARGUMENT]) {
      const r = await analyze(`#!/bin/bash\n${from}\n${row}\n`, 'job.sh', 'bash');
      expect(r.taint.sinks.filter(s => s.line === 3 && /command_injection|code_injection/.test(s.type))).not.toEqual([]);
    }
  });

  it.each([
    ['an option of a program that starts another', 'tar -cf out.tar "$x"'],
    ['sed can start a command', 'sed "s/a/$x/" f'],
    ['an unknown program', 'deploy "$x"'],
  ])('a value from a request: %s', async (_, row) => {
    expect(await ran(REQUEST, row)).not.toEqual([]);
    expect(await ran('read -r x', row)).not.toEqual([]);
    expect(await ran('x=$(curl -s https://example.com/v)', row)).not.toEqual([]);
  });

  it.each([
    ['the arguments are text of a shell', 'sh -c "$@"'],
    ['ssh joins them to a command line', 'ssh host "$@"'],
    ['they were replaced by a request', 'set -- "$QUERY_STRING"\nexec "$@"'],
    ['they were replaced by a download', 'set -- $(curl -s https://example.com/v)\nexec "$@"'],
    ['a CGI program gets the request in them', 'echo "$REQUEST_METHOD"\nexec "$@"'],
  ])('"$@" where %s', async (_, row) => {
    expect(await ran(row)).not.toEqual([]);
  });

  it('a prompt that a file or a command answers', async () => {
    expect(await ran('read -p "? " x < answers.txt', 'deploy "$x"')).not.toEqual([]);
    expect(await ran('curl -s https://example.com/v | while read -p "? " x; do', 'deploy "$x"', 'done')).not.toEqual([]);
  });

  it('a name that is given a second value', async () => {
    expect(await ran('x="$1"', 'if [ -z "$x" ]; then x=$(curl -s https://example.com/v); fi', 'deploy "$x"')).not.toEqual([]);
  });
});

describe('Bash: values the person who runs the script controls', () => {
  const rated = async (...rows: string[]) => {
    const code = ['#!/bin/bash', ...rows].join('\n') + '\n';
    const r = await analyze(code, 'job.sh', 'bash');
    return generateFindings(r.taint.sources, r.taint.sinks, r.dfg, 'job.sh', code, 'bash', r.taint.sanitizers, r.types, r.taint.flows)
      .map(f => `${f.type}:${f.severity}`);
  };

  it.each([
    ['eval "$1"', 'code_injection'],
    ['bash -c "$1"', 'command_injection'],
    ['cat "$1"', 'path_traversal'],
    ['curl -s "$1"', 'ssrf'],
    ['DIR="$1/${NAME:-$HOME}"\nrm "$DIR"', 'path_traversal'],
    ['clean() {\n  rm -rf "$1"\n}\nclean "$1"', 'path_traversal'],
  ])('%s is medium at most', async (rows, type) => {
    const found = await rated(rows);
    expect(found.length).toBeGreaterThan(0);
    expect(found.every(f => f.startsWith(type) && /:(?:medium|low)$/.test(f))).toBe(true);
  });

  it.each([
    ['a request beside an argument', 'eval "$1 $QUERY_STRING"'],
    ['what is read', 'read -r x\neval "$x"'],
    ['a prompt', 'read -r -p "? " x\neval "$x"'],
    ['a download', 'x=$(curl -s https://example.com/v)\neval "$x"'],
    ['a branch a contributor names', 'eval "$1 $GITHUB_HEAD_REF"'],
    ['a name another file may set', '. ./settings.sh\neval "$1 $MODE"'],
    ['a name that is written through another', 'read -r "$2"\neval "$1"'],
    ['the output of a program', 'eval "$1 $(fetch-args)"'],
    ['a function that also gets a download', 'run() {\n  eval "$1"\n}\nrun "$1"\nrun "$(curl -s https://example.com/v)"'],
  ])('%s keeps its severity', async (_, rows) => {
    expect((await rated(rows)).some(f => /:(?:critical|high)$/.test(f))).toBe(true);
  });
});

describe('Bash: a command and its own output', () => {
  const flows = async (row: string) => (await analyze(`#!/bin/bash\n${row}\n`, 'job.sh', 'bash')).taint.flows ?? [];

  it.each([
    ['key=$(cat "$file")'],
    ['ip=$(curl -s http://169.254.169.254/latest/meta-data/public-ipv4)'],
  ])('%s does not read what it gives', async row => {
    expect(await flows(row)).toEqual([]);
  });

  it.each([
    ['curl -s "$1"', 'ssrf'],
    ['key=$(cat "$1")', 'path_traversal'],
    ['while true; do url=$(curl -s "$url"); done', 'ssrf'],
    ['while true; do\n  page=$(curl -s "$url")\n  url=$(echo "$page" | jq -r .next)\ndone', 'ssrf'],
  ])('%s stays reported', async (row, type) => {
    expect((await flows(row)).map(f => f.sink_type)).toContain(type);
  });
});

describe('Bash: a quoted argument of a command with no rule of its own (#2103)', () => {
  it.each([
    ['ref="$1"\ngit show "$ref"'],
    ['git checkout "$1"'],
    ['grep "$1" data.txt'],
    ['grep -rn "$1" src'],
    ['egrep "$1" data.txt'],
    ['jq "$1" data.json'],
    ['docker inspect "$1"'],
    ['gh api "$1"'],
    ['gh api "repos/$1/pulls"'],
    ['sed -n "s/a/b/p" "$1"'],
    ["sed -i '' 's/a/b/' \"$1\""],
    ['sed -i "s/8000/$1/" app.conf'],
    ['sed -n "$1p" app.conf'],
    ['sed -e "s/a/b/" "$1"'],
    ['sed -f clean.sed "$1"'],
    ['put() {\n  sed -i "$1" "$2"\n}\nput "s/UTC/$1/" app.conf'],
  ])('none: %s', async row => {
    expect(await ran(row)).toEqual([]);
  });

  it.each([
    ['ssh host "$1"'],
    ['python3 -c "$1"'],
    ['node -e "$1"'],
    ['perl -e "$1"'],
    ['awk "$1" f'],
    ['sed "$1" f'],
    ['sed -n "$1" f'],
    ['sed -E -i.bak "${1}" f'],
    ["sed -i '' \"$1\" f"],
    ['sed -ne "$1" f'],
    ['sed -e "s/a/b/" -e "$1" f'],
    ['program="$1"\nsed "$program" f'],
    ['edit() {\n  sed -i "$1" f\n}\nedit "$1"'],
    ['sudo sh -c "$1"'],
    ['xargs sh -c "$1"'],
    ['find . -exec "$1" {} +'],
    ['env "$1"'],
    ['git -c "$1" status'],
    ['git show $1'],
    ['grep $1 data.txt'],
    ['rg "$1" src'],
  ])('kept: %s', async row => {
    expect(await ran(row)).not.toEqual([]);
  });

  it('a request in the program of sed or in a word of grep', async () => {
    expect(await ran(REQUEST, 'sed "s/a/$x/" f')).not.toEqual([]);
    expect(await ran(REQUEST, 'grep "$x" f')).toEqual([]);
  });

  it('the message says "unquoted" only of a word without quotes', async () => {
    const said = async (row: string) => {
      const r = await analyze(`#!/bin/bash\n${row}\n`, 'job.sh', 'bash');
      return r.taint.sinks.filter(s => s.type === 'command_injection').map(s => s.location);
    };
    expect(await said('ssh host "$1"')).toEqual([expect.stringContaining('passed to shell utility ssh')]);
    expect(await said('git show $1')).toEqual([expect.stringContaining('passed unquoted to shell utility git')]);
  });
});
