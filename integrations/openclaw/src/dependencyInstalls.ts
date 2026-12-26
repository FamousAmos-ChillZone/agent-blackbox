/**
 * Which packages a shell command installs by name — the OpenClaw runtime's copy of
 * `plugins/blackbox/detection/command_line/dependency_installs.py` (the canonical side; read its
 * module doc for the why of every rule). `pip install evil==1.0` is pypi `evil` `1.0`.
 *
 * The words are the shell's own (`splitWords`, the ONE lexer in shellFiles.ts), so quoting or
 * escaping a name changes nothing: `pip install e"v"il`, `ev\il` and `npm install e''vil` all
 * install `evil`. A requirement is read the way pip reads it — extras and every comparison taken
 * off the name; only an exact pin (`==` / `===`) gives a version. An option's value
 * (`-r req.txt`, `--index-url URL`, `--registry URL`) is never a package.
 *
 * Held to the Python by `tests/parity/shell_files_fixtures.json` ("installs") through
 * `test/shell-files-parity.mjs`, and by `identifier_fixtures.json` ("dependencyParses").
 *
 * Usage:
 *   parseDependencyInstalls('pip install "evil[x]>=1" requests==2.31.0')
 *   // [{ ecosystem: "pypi", name: "evil", version: "" }, { ecosystem: "pypi", name: "requests", version: "2.31.0" }]
 */
import { program, verb, verbAt } from "./managerSpellings.js";
import { SEPARATORS, splitWords } from "./shellFiles.js";

export interface ParsedPackage {
  ecosystem: string;
  name: string;
  version: string;
}

/** The cheap gate, read with quotes and backslashes taken out: no manager word, no parse. */
const MANAGER_WORD = /(?<![\p{L}\p{N}_])(?:pip|uv|uvx|pipx|npm|pnpm|yarn|bun|bunx|npx|cargo|gem|brew)/iu;
// Python's `$` (no MULTILINE) also matches just before a final newline: `(?=\n?$)` is that in JS.
const PYTHON = /^python(?:\d+(?:\.\d+)*)?(?=\n?$)/;
/** manager → {subcommand (or "" for none): ecosystem}. */
const MANAGERS: Record<string, Record<string, string>> = {
  pip: { install: "pypi" },
  uv: { add: "pypi" },
  uvx: { "": "pypi" },
  pipx: { install: "pypi", run: "pypi" },
  // npm and gem by their full names: every shortening and misspelling they take is `verb`'s.
  npm: { install: "npm", "install-test": "npm", "install-ci-test": "npm", update: "npm", link: "npm", exec: "npm" },
  pnpm: { add: "npm", install: "npm", i: "npm", update: "npm", up: "npm", upgrade: "npm", dlx: "npm" },
  yarn: { add: "npm", dlx: "npm" },
  bun: { add: "npm", install: "npm", i: "npm" },
  npx: { "": "npm" },
  bunx: { "": "npm" },
  cargo: { add: "cargo", install: "cargo" },
  gem: { install: "rubygems", update: "rubygems", exec: "rubygems" },
  brew: { install: "homebrew" },
};
/** Two-word subcommands: `uv pip install`, `uv tool install|run`, `yarn global add`. */
const DEEPER: Record<string, readonly string[]> = { "uv pip": ["install"], "uv tool": ["install", "run"], "yarn global": ["add"] };
/** Subcommands that run the first package they name; every later word is its own argument. */
const RUNS_FIRST = new Set(["", "run", "dlx", "exec"]);
/** Options whose next word is their value (a file, an address, a folder), never a package. */
const VALUE_OPTIONS = new Set([
  "-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url", "--extra-index-url",
  "--index", "--default-index", "-f", "--find-links", "-t", "--target", "--python", "-p", "--prefix", "--root",
  "--src", "--platform", "--python-version", "--implementation", "--abi", "--cache-dir", "--trusted-host",
  "--proxy", "--timeout", "--retries", "--cert", "--client-cert", "--log", "--report", "--exists-action",
  "--upgrade-strategy", "--progress-bar", "--group", "--extra", "--registry", "--tag", "--cache", "--userconfig",
  "-C", "--dir", "--cwd", "--filter", "-w", "--workspace", "--otp", "--scope", "--omit", "--include",
  "--install-strategy", "--source", "--install-dir", "--bindir", "--features", "-F",
  "--manifest-path", "--package", "--rename", "--branch", "--rev", "--git", "--path", "--system",
]);
/** Options that take a value only for one ecosystem. */
const ECOSYSTEM_ONLY: Record<string, string> = { "--system": "rubygems", "-p": "pypi", "-F": "cargo", "-C": "npm" };
/** A PEP 508 requirement: the name, optional extras, then an optional version clause. */
const REQUIREMENT = /^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*((?:===|==|~=|!=|>=|<=|<|>|@|;).*)?(?=\n?$)/;
const EXACT_PIN = /^===?\s*([A-Za-z0-9._+!-]+)\s*(?:;.*)?(?=\n?$)/;
/** One exact version as gem and cargo write it (`1.0.4`, `= 1.0.4`); a range is none. */
const EXACT_VERSION = /^=?\s*v?(\d[A-Za-z0-9._+-]*)$/;
const NOT_A_NAME = ["http://", "https://", "/", ".", "~", "git+", "file:", "@git"];
const ARCHIVE_ENDINGS = [".whl", ".tar.gz", ".tgz", ".zip", ".gem"];
const NPM_NAME = /^(?:@[A-Za-z0-9._-]+\/)?[A-Za-z0-9._-]+$/;
const OTHER_NAME = /^[A-Za-z0-9._+/-]+$/;

/** The one version `version` names, or "" for a range or nothing (what it brings can not be told). */
function exact(version: string): string {
  return EXACT_VERSION.exec(version.trim())?.[1] ?? "";
}

/**
 * The value glued to `word` and whether the next word is its value, when `word` is the option that gives the version of
 * the packages an install names, else null: gem's `-v X`, `-vX`, `--version X`, cargo's `--version X` and `--vers X`.
 */
function versionOption(word: string, ecosystem: string): { value: string; next: boolean } | null {
  if (ecosystem !== "rubygems" && ecosystem !== "cargo") return null;
  const equals = word.indexOf("=");
  const option = equals < 0 ? word : word.slice(0, equals);
  if (option.length >= "--vers".length && "--version".startsWith(option)) {
    return { value: equals < 0 ? "" : word.slice(equals + 1), next: equals < 0 };
  }
  return ecosystem === "rubygems" && word.startsWith("-v") ? { value: word.slice(2), next: word === "-v" } : null;
}

/** The exact version an option of the install whose words begin at `start` gives its packages, or "". */
function versionGiven(words: string[], start: number, ecosystem: string): string {
  let given = "";
  for (let index = start; index < words.length && !SEPARATORS.has(words[index]!) && words[index] !== "--"; index += 1) {
    const option = versionOption(words[index]!, ecosystem);
    if (option) given = exact(option.next ? words[index + 1] ?? "" : option.value);
  }
  return given;
}

/** `{name, version}` for one install word in `ecosystem`, or null when it names no package. */
function packageOf(raw: string, ecosystem: string): { name: string; version: string } | null {
  const token = raw.trim();
  if (!token || NOT_A_NAME.some((prefix) => token.startsWith(prefix)) || ARCHIVE_ENDINGS.some((end) => token.toLowerCase().endsWith(end))) {
    return null;
  }
  const colon = ecosystem === "rubygems" ? token.indexOf(":") : -1;
  if (colon >= 0) {   // gem install name:1.2.3
    const name = token.slice(0, colon);
    return REQUIREMENT.test(name) ? { name, version: exact(token.slice(colon + 1)) } : null;
  }
  if (ecosystem === "pypi" || ecosystem === "rubygems") {
    const found = REQUIREMENT.exec(token);
    if (!found) return null;
    const pin = EXACT_PIN.exec(found[2] ?? "");
    return { name: found[1]!, version: pin ? pin[1]! : "" };
  }
  const at = token.lastIndexOf("@");
  if (at > 0) {   // a scoped npm name starts with @
    const version = token.slice(at + 1);
    return { name: token.slice(0, at), version: ecosystem === "cargo" ? exact(version) || version : version };   // name@=1.2.3
  }
  return (ecosystem === "npm" ? NPM_NAME : OTHER_NAME).test(token) ? { name: token, version: "" } : null;
}

/** `[ecosystem, subcommand by its full name, where its packages start]` for a manager word at `index`, else `["", "", -1]`. */
function managerAt(words: string[], index: number): [string, string, number] {
  let name = program(words[index]!);
  if (PYTHON.test(name) && words[index + 1] === "-m" && index + 2 < words.length) {
    index += 2;
    name = program(words[index]!);
  }
  const table = Object.hasOwn(MANAGERS, name) ? MANAGERS[name]! : null;
  if (!table) return ["", "", -1];
  if (Object.hasOwn(table, "")) return [table[""]!, "", index + 1];
  const verbFrom = (start: number): [number, string] => {
    const found = verbAt(name, words, start);
    return [found, found < words.length ? verb(name, words[found]!) : ""];
  };
  const [at, sub] = verbFrom(index + 1);
  const deeper = Object.hasOwn(DEEPER, `${name} ${sub}`) ? DEEPER[`${name} ${sub}`]! : null;
  if (deeper) {
    const [then, third] = verbFrom(at + 1);
    return deeper.includes(third) ? [name === "uv" ? "pypi" : "npm", third, then + 1] : ["", "", -1];
  }
  return Object.hasOwn(table, sub) ? [table[sub]!, sub, at + 1] : ["", "", -1];
}

/**
 * Every package `command` installs by name, as `[{ecosystem, name, version}, ...]` in order, each
 * once (see the module doc). Empty when the command installs nothing by name.
 */
export function parseDependencyInstalls(command: string): ParsedPackage[] {
  if (!command || !MANAGER_WORD.test(command.replace(/["'\\]/g, ""))) return [];
  const words = splitWords(command);
  const out: ParsedPackage[] = [];
  const seen = new Set<string>();
  let index = 0;
  while (index < words.length) {
    const [ecosystem, sub, start] = managerAt(words, index);
    if (start < 0) { index += 1; continue; }
    index = start;
    const given = versionGiven(words, start, ecosystem);
    while (index < words.length && !SEPARATORS.has(words[index]!)) {
      const word = words[index]!;
      index += 1;
      if (word.startsWith("-")) {
        const version = versionOption(word, ecosystem);
        if (version ? version.next : VALUE_OPTIONS.has(word) && (ECOSYSTEM_ONLY[word] ?? ecosystem) === ecosystem) index += 1;
        continue;
      }
      const parsed = packageOf(word, ecosystem);
      if (!parsed) continue;
      parsed.version ||= given;
      const key = `${ecosystem}:${parsed.name.toLowerCase()}:${parsed.version}`;
      if (!seen.has(key)) {
        seen.add(key);
        out.push({ ecosystem, name: parsed.name, version: parsed.version });
      }
      if (RUNS_FIRST.has(sub)) break;   // `npx pkg arg…`: only the first word is a package, the rest are its arguments
    }
    while (index < words.length && !SEPARATORS.has(words[index]!)) index += 1;
  }
  return out;
}
