/**
 * Whether a group is the person's own user-private group: the one group a file of theirs may be writable by and still
 * be theirs alone (a live round on a fresh Ubuntu desktop, 2026-12-24).
 *
 *   personalGroup(found.gid)   // -> true only for this user's primary group, named after them, with no one else in it
 *
 * WHY: Ubuntu (and Debian, Fedora) give every account its own group and a umask of 002, so the folders a person makes
 * are group-writable by that group, which holds only them. The runner lookup's file checks refused every group-write,
 * so on a stock Ubuntu desktop the listener proof could never run and OpenClaw's calls were judged by the plugin. A
 * group-writable file is still the person's alone when its group is THEIR private group: their primary group, named
 * after them, with no members listed, and no other account whose primary group it is. Any shared group (a `users`,
 * `staff` or project group) still refuses.
 *
 * What it reads: `/etc/group` and `/etc/passwd`, fixed paths, never chosen by an environment variable (this code runs
 * in an agent's own process, which sets its environment). A group or account that lives only in a directory service
 * (LDAP, sssd) is not listed there: such a group is not proven private, and refuses. The Python client's
 * `platform/owner_group.py` reads the same files by the same rule.
 */

import * as fs from "node:fs";
import * as os from "node:os";

/** Where the accounts are listed; tests pass their own. */
export interface AccountFiles {
  group: string;
  passwd: string;
}

export const ACCOUNT_FILES: AccountFiles = { group: "/etc/group", passwd: "/etc/passwd" };
/** The most of one account file read (a machine's are a few KiB). */
const MAX_ACCOUNT_BYTES = 4 * 1024 * 1024;
const NUMBER = /^\d+$/;

function entries(file: string): string[][] | null {
  try {
    if (fs.statSync(file).size > MAX_ACCOUNT_BYTES) return null;
    return fs.readFileSync(file, "utf8").split("\n").filter((line) => line && !line.startsWith("#")).map((line) => line.split(":"));
  } catch {
    return null;
  }
}

/** Whether *gid* is this user's own private group (module doc); false when the account files can not be read. */
export function personalGroup(gid: number, files: AccountFiles = ACCOUNT_FILES): boolean {
  const uid = process.getuid?.();
  if (uid === undefined || gid !== process.getgid?.()) return false;
  const groups = entries(files.group);
  const users = entries(files.passwd);
  if (groups === null || users === null) return false;
  const listed = groups.filter((fields) => fields.length >= 4 && NUMBER.test(fields[2]) && Number(fields[2]) === gid);
  if (listed.length !== 1 || listed[0][0] !== os.userInfo().username || listed[0][3].trim() !== "") return false;
  const primary = users.filter((fields) => fields.length >= 4 && NUMBER.test(fields[3]) && Number(fields[3]) === gid);
  return primary.length === 1 && NUMBER.test(primary[0][2]) && Number(primary[0][2]) === uid;
}
