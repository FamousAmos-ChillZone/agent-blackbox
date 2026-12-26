/**
 * How a package manager may be spelled in a command: its program, what stands before its verb, and the verb — the
 * OpenClaw runtime's copy of `plugins/blackbox/kernel/threat_ids/manager_spellings.py` (the canonical side; read its
 * module doc for the source of every table). Held to it by `tests/parity/shell_files_fixtures.json` ("installs").
 *
 * Usage:
 *   const at = verbAt("cargo", ["cargo", "+nightly", "-q", "install", "x"], 1);   // 3
 *   verb("gem", "ins");   // "install"
 */
const VERSIONED = /^(pip|gem)\d+(?:\.\d+)*$/;
/** npm's verb → every other word npm takes for it. */
const NPM_WORDS: Record<string, string> = {
  "install": "ad add i in ins inst insta instal isnt isnta isntal isntall",
  "install-test": "install-t install-te install-tes it",
  "install-ci-test": "cit sit si install-ci install-ci- install-ci-t install-ci-te install-ci-tes clean-install- clean-install-t clean-install-te clean-install-tes clean-install-test",
  "ci": "clean-install install-clean isntall-clean ic",
  "update": "u ud udp udpa udpat udpate up upd upda updat upg upgr upgra upgrad upgrade",
  "exec": "exe x",
  "init": "cr cre crea creat create ini inn inni innit",
  "link": "lin ln",
};
const NPM_VERBS = new Map(Object.entries(NPM_WORDS).flatMap(([name, words]) => words.split(" ").map((word) => [word, name] as const)));
/** gem's verb → its shortest beginning that names no other command. */
const GEM_VERBS: ReadonlyArray<readonly [string, string]> = [["install", "ins"], ["update", "up"], ["exec", "ex"]];
/** Options a manager takes before its verb whose next word is their value. */
const VALUE_OPTIONS = new Set([
  // npm, pnpm, yarn, bun
  "--prefix", "-C", "--dir", "--cwd", "--loglevel", "--registry", "--userconfig", "--globalconfig", "--cache", "--workspace",
  "-w", "--filter", "-F", "--tag", "--omit", "--include", "--location", "--install-strategy", "--otp", "--scope", "--before",
  "--node-options", "--config", "--color", "--reporter", "--cache-folder", "--modules-folder", "--global-folder", "--mutex",
  // pip
  "--log", "--proxy", "--retries", "--timeout", "--exists-action", "--trusted-host", "--cert", "--client-cert", "--cache-dir",
  "--use-feature", "--use-deprecated", "--python", "--keyring-provider",
  // cargo, uv, poetry, pdm, gem
  "-Z", "--directory", "--project", "--config-file", "--allow-insecure-host", "-P", "-p",
]);
/** Those of them that stand alone for one manager (npm's `-p` is `--parseable`, pnpm's `-w` the workspace root). */
const FLAGS = new Map([["npm", ["-p", "-P", "--color"]], ["pnpm", ["-p", "-P", "-w", "--color"]], ["yarn", ["-p", "-P"]], ["bun", ["-p"]]]);
/** The words npm and pnpm take as a flag's value when they follow it (`--global true`, `--color always`). */
const FLAG_VALUES = new Set(["true", "false", "always"]);

/** The manager `word` runs, in small letters, without its folder or version suffix (`pip3.12` is `pip`). */
export function program(word: string): string {
  const name = word.slice(word.lastIndexOf("/") + 1).toLowerCase();
  return VERSIONED.exec(name)?.[1] ?? name;
}

/** The command `word` is to `manager`, by its full name; a word it takes for no other command as it is. */
export function verb(manager: string, word: string): string {
  const said = word.toLowerCase();
  if (manager === "npm") return NPM_VERBS.get(said) ?? said;
  if (manager !== "gem") return said;
  if (said === "i") return "install";
  return GEM_VERBS.find(([name, shortest]) => said.startsWith(shortest) && name.startsWith(said))?.[0] ?? said;
}

/**
 * Where the verb of `manager` stands in `words` from `start`: past a toolchain, its options and their values.
 * `words.length` when only options follow.
 */
export function verbAt(manager: string, words: string[], start: number): number {
  let at = start;
  if (manager === "cargo" && /^\+./s.test(words[at] ?? "")) at += 1;
  while (at < words.length && words[at]!.startsWith("-")) {
    const valued = VALUE_OPTIONS.has(words[at]!) && !FLAGS.get(manager)?.includes(words[at]!);
    at += valued || ((manager === "npm" || manager === "pnpm") && FLAG_VALUES.has(words[at + 1] ?? "")) ? 2 : 1;
  }
  return Math.min(at, words.length);
}
