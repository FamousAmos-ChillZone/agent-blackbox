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
/** Where the accounts are listed; tests pass their own. */
export interface AccountFiles {
    group: string;
    passwd: string;
}
export declare const ACCOUNT_FILES: AccountFiles;
/** Whether *gid* is this user's own private group (module doc); false when the account files can not be read. */
export declare function personalGroup(gid: number, files?: AccountFiles): boolean;
