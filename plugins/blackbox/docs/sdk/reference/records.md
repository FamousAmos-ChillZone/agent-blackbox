<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# Records

Every record the API sends or takes. A client keeps any field it does not know yet, so an older client still works with a newer engine.

Back to [the reference](README.md).

## ActivityEntry

One entry of the activity trail. ``at`` is when (unix seconds; 0 when the row has no time), ``event`` the hook event (``pre_tool_call``, ``session_start``, ``flagged`` for a finding's own row, …), ``agent`` the agent that recorded it (``hermes``, ``claude-code``, …), ``tool`` and ``tool_call_id`` the tool call it is about ("" when none), ``decision`` what the hook decided ("" when it recorded none), ``finding_count`` how many findings the row holds and ``findings`` each one's title (at most ``engine.activity.MAX_FINDINGS``).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agent` | text | no | The agent that recorded it, such as hermes or claude-code. |
| `at` | number | no | When it happened, in seconds since 1970 (UTC); 0 when the record has no time. |
| `decision` | text | no | What the hook decided; empty when it recorded no decision. |
| `event` | text | no | The hook event, such as pre_tool_call, session_start, or flagged for a finding's own entry. |
| `finding_count` | whole number | no | How many findings the entry holds. |
| `findings` | list of [ActivityFinding](records.md#activityfinding) | no | Each finding's title (at most 50). |
| `tool` | text | no | The tool the call was to; empty when the entry is about no tool call. |
| `tool_call_id` | text | no | The id of the tool call it is about; empty when none. |

## ActivityFinding

One finding of an activity entry: its title (secrets removed).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `title` | text | no | The finding's title, with secrets removed. |

## AdditionChange

A change sent to addition ``name`` of a shield: ``body`` is the add-on's own (its JSON object, as it takes it).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `body` | object | yes | The add-on's own JSON object for the change, as the add-on takes it. |
| `name` | text | yes | The addition on the shield the change is sent to. |

## AddressBlock

Refuse an address inbound for *minutes* (5 to 10080; 60 when not given): applies at once (it only protects more). Never this machine's own address.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `ip` | text | yes | The IP address to refuse inbound (never this machine's own). |
| `minutes` | whole number | no | How long to block it, in minutes (5 to 10080; 60 when not given). |

## AddressUnblock

Unblock one address (that waits for the person).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `ip` | text | yes | The IP address to unblock (that waits for the person). |

## Agent

An agent on this machine: whether it is installed and whether Blackbox protects it.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `custom` | true or false | no | True for a developer's own agent registered by name rather than found on this machine. |
| `folder` | text | no | The agent's home or workspace folder; empty when none was found. |
| `id` | text | yes | The agent's stable id: its kind alone, its kind plus a hash of its folder, or custom:<name> for a custom agent. |
| `installed` | true or false | no | True when the agent was found on this machine (a custom agent: while it is registered). |
| `kind` | text | no | The agent's kind: hermes, openclaw, or custom for a developer's own agent. |
| `name` | text | no | The agent's name as a person reads it (Hermes, OpenClaw, or a custom agent's own name). |
| `protected` | true or false | no | True when Blackbox protects this agent now; always false for a custom agent. |
| `reason` | text | no | When the agent is not installed, why, in plain words for the person; empty otherwise. |

## AgentAction

One thing an instance did, as its timeline shows it: when, the hook event's ``kind``, the ``tool`` and a short redacted summary of ``what`` it did, Blackbox's ``verdict`` and, for a stop, the ``reason`` the agent was told. ``late``: it arrived after its instance had ended. ``entry_id``: the entry's one id. Never a prompt's text: a prompt the person chose to keep is read by its ``entry_id`` (``agents.kept_prompt``), behind the person's own switch.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `at` | number | yes | When Blackbox recorded the event, in seconds since 1970 (only a refusal by the operating system's protection carries its own time). |
| `entry_id` | text | no | This timeline entry's stable id, used to read a prompt the person chose to keep. |
| `kind` | text | no | The hook event: session_start, prompt, pre_tool, turn_end, stop, subagent_start and the like; post_tool only when it came too late or was refused. |
| `late` | true or false | no | True when the event arrived after its instance had already ended. |
| `reason` | text | no | For a block, too-late or flag, what the agent was told or why it was flagged; empty otherwise. |
| `tool` | text | no | The tool the agent called; empty for an event that is not a tool call. |
| `verdict` | `` \| `allow` \| `flag` \| `block` \| `too-late` | no | Blackbox's verdict: allow, flag, block, too-late (decided to stop it, but it ran), or empty for no verdict. |
| `what` | text | no | A short, redacted summary of what it did, such as a command's start or a file's path. |

## AgentAttachCoverage

The coverage bar (the owner's): whether new agents are protected automatically (``auto_attach``; None while the settings are not read yet, never "off"), each agent Blackbox does not protect that the person did not switch off, and the recent automatic protections, newest last.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `auto_attach` | true or false or null | no | True when new agents are protected automatically; null while the settings are not read yet. |
| `recent` | list of [AttachedAgent](records.md#attachedagent) | no | The agents protected automatically lately, newest last. |
| `unprotected` | list of [AttachedAgent](records.md#attachedagent) | no | Each agent found that Blackbox does not protect and the person did not switch off. |

## AgentCoverage

One coding agent kind (``agent``, its ``name``): whether Blackbox's hooks are in its config (``state``, said in ``detail``), its last hook event and how many it sent, and how many of its processes run now with no Blackbox session (``unprotected_runs``). ``config`` is its hook config file, ``sessions`` its recent sessions (newest first, at most 20), ``trust_note`` the step the agent asks its person for before hooks run ("" when none), and ``sandboxed`` whether File Shield's sandbox still starts it (a switch of its own, beside the hooks).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agent` | text | yes | The coding agent's id, such as claude-code. |
| `config` | text | no | The path of the config file its hooks go in. |
| `detail` | text | no | The state explained in a sentence for the person. |
| `events` | whole number | no | How many hook events it has sent in total. |
| `last_event` | number or null | no | When its latest hook event arrived, in seconds since 1970; null when none has arrived. |
| `name` | text | no | The coding agent's name as a person reads it. |
| `sandboxed` | true or false | no | True when File Shield's sandbox still starts this agent (a switch separate from the hooks). |
| `sessions` | list of [AgentHookSession](records.md#agenthooksession) | no | Its recent sessions as its hooks reported them, newest first, at most 20. |
| `state` | text | no | Whether its hooks work: connected, hooked, trust-required, degraded, available (found here, hooks not installed) or off. |
| `trust_note` | text | no | The step the agent asks its person to take before hooks run; empty when there is none. |
| `unprotected_runs` | whole number | no | How many of its processes are running now with no Blackbox session. |

## AgentFacet

One agent a history view can be narrowed to: its id and its display name.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `id` | text | yes | The agent's id, used as a history filter. |
| `name` | text | no | The agent's name as a person reads it. |

## AgentHistoryFacets

What a history view offers to narrow by (``agents.history_facets``): the agents and the project folder names among every ended instance of one kind.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agents` | list of [AgentFacet](records.md#agentfacet) | no | The agents found among the ended instances, which a history view can be narrowed to. |
| `projects` | list of text | no | The project folder names found among the ended instances, sorted. |

## AgentHookSession

One recent session of a coding agent, as its hooks reported it (``agent_hooks.AgentRow.sessions``): its hashed ``id``, when it was ``first`` and ``last`` seen, its hook ``events``, ``tools`` judged, ``blocked`` and ``too_late`` actions, its project ``folder``'s name, whether it ``ended``, and whether it ran in File Shield's sandbox.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `blocked` | whole number | no | How many of its actions Blackbox blocked. |
| `ended` | true or false | no | True when the session has ended. |
| `events` | whole number | no | How many hook events it sent. |
| `first` | number | no | When its first hook event arrived, in seconds since 1970. |
| `folder` | text | no | The name of the project folder it worked in; empty when not known. |
| `id` | text | yes | The session's hashed id (never the agent's own session id). |
| `last` | number | no | When its latest hook event arrived, in seconds since 1970. |
| `sandboxed` | true or false | no | True when it was seen running inside File Shield's OS sandbox. |
| `too_late` | whole number | no | How many actions Blackbox decided to stop but whose answer came too late, so they ran. |
| `tools` | whole number | no | How many of its tool calls Blackbox judged. |

## AgentHooksChanged

What turning a coding agent's hooks on or off did (``agents.set_hooks``): the ``agent``, whether its hooks are now ``enabled``, the config file written (``target``), a ``note`` (an install's words, or the trust step the agent still asks for) and whether that trust step is still needed (``trust_required``: hooks written are not hooks run).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agent` | text | yes | The coding agent's id. |
| `enabled` | true or false | no | True when its hooks are now on; false when they were removed. |
| `note` | text | no | An installer message, or the trust step the agent still asks for; empty when none. |
| `target` | text | no | The path of the config file that was written. |
| `trust_required` | true or false | no | True when the agent still asks its person to trust the hooks before they run. |

## AgentInstance

One agent session (``kind`` "session") or a sub-agent it started ("sub-agent", its session in ``parent``). ``status`` is live, waiting (for its person: ``waiting_for`` says for what) or ended (``ended``, ``end_reason``). ``protection`` is how it runs: in the OS sandbox, only its shells sandboxed, or with Blackbox's hooks only, said in words in ``protection_label``. The counts are its tool calls Blackbox judged, stopped, flagged, and decided to stop too late (they ran). ``root_note`` says when a program it started runs as root. ``type`` is a sub-agent's type (Explore, …) or an agent's --agent name; ``prompts`` how many prompts it was given; ``latest_action`` its newest timeline entry (``last_action`` the same as one summary line). ``cwd`` (its working folder) and ``profile`` (the config home it ran with, "" = the default) are the owner's only: "" for any other caller; so is ``pid``, its agent process (0 when it could not be found, and for any other caller). ``root``: a program it started runs as root now (false once it ended); ``events`` its hook events so far; ``waiting`` what it waits for (``idle``: the person's next message, ``permission``: an answer, ``attention``; "" once it ended), said in words in ``waiting_for``.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agent` | text | yes | The id of the agent it belongs to, such as claude-code. |
| `agent_name` | text | no | The agent product's name as a person reads it, such as Claude Code or Hermes. |
| `checked` | whole number | no | How many of its tool calls Blackbox judged. |
| `cwd` | text | no | Its working folder's full path; only for the machine's owner, empty for any other caller. |
| `end_reason` | text | no | Why it ended: the agent's own word, or finished, ended, session-ended, process-exit or quiet. |
| `ended` | number or null | no | When it ended, in seconds since 1970; null while it is still running. |
| `events` | whole number | no | How many hook events it has sent so far. |
| `flagged` | whole number | no | How many of its actions Blackbox flagged. |
| `id` | text | yes | The instance's id, <agent>:<16 hex> (a sub-agent adds /<12 hex>), used to ask for it again. |
| `kind` | `session` \| `sub-agent` | yes | What it is: session (an agent session) or sub-agent (one a session started). |
| `last` | number | no | When its latest hook event arrived, in seconds since 1970. |
| `last_action` | text | no | Its newest timeline entry as one summary line (the tool and what it did). |
| `latest_action` | [AgentAction](records.md#agentaction) or null | no | Its newest timeline entry; null when it has none yet. |
| `launch` | text | no | How it was started: interactive, headless, sdk, ide, background, maintenance, sub-agent or unknown. |
| `model` | text | no | The model it ran with, when its hooks or command line said; empty when not known. |
| `parent` | text | no | For a sub-agent, the id of the session that started it; empty for a session. |
| `pid` | whole number | no | Its agent process id; 0 when it could not be found, and for any caller other than the owner. |
| `profile` | text | no | The config home it ran with (empty means the default); only for the owner, empty for other callers. |
| `project` | text | no | The name of the project folder it worked in (the name only, never the full path). |
| `prompts` | whole number | no | How many prompts it was given. |
| `protection` | `sandboxed` \| `shells` \| `hooks` | no | How it runs: sandboxed (in the OS sandbox), shells (only its shells sandboxed) or hooks (hooks only). |
| `protection_label` | text | no | The protection said in words for the person. |
| `refused` | whole number | no | How many of its actions Blackbox stopped in time. |
| `root` | true or false | no | True when a program it started is running as root right now; false once it has ended. |
| `root_note` | text | no | A warning when a program it started runs, or just ran, as root; empty otherwise. |
| `started` | number | no | When Blackbox received the instance's first hook event, in seconds since 1970. |
| `status` | `live` \| `waiting` \| `ended` | yes | live (running), waiting (for its person; see waiting_for) or ended. |
| `sub_agents` | list of text | no | The ids of the sub-agents this instance started, oldest first. |
| `task` | text | no | A sub-agent's task title from the call that started it, redacted; never its prompt. |
| `too_late` | whole number | no | How many actions Blackbox decided to stop but whose answer came too late, so they ran. |
| `type` | text | no | A sub-agent's type (such as Explore), or the agent name an agent was started with; empty when none. |
| `waiting` | `` \| `idle` \| `permission` \| `attention` | no | What it waits for: idle (the person's next message), permission (an answer), attention, or empty. |
| `waiting_for` | text | no | What it waits for, in words for the person; empty when it is not waiting. |

## AgentInstructionFile

One instruction file in effect for a profile (CLAUDE.md, AGENTS.md, a rules file): where (``scope``: user, project, above the project, rules), how big, when changed, and its ``text`` through Blackbox's redactor ("" when larger than the reader's bound or unreadable; ``truncated`` then says so).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `modified` | number | no | When the file last changed, in seconds since 1970. |
| `path` | text | yes | The instruction file's full path. |
| `scope` | text | no | Where it applies: user, project, above the project, or rules. |
| `size` | whole number | no | The file's size, in bytes. |
| `text` | text | no | The file's text with secrets redacted; empty when too large or unreadable (see truncated). |
| `truncated` | true or false | no | True when the text was left out because the file was too large or could not be read. |

## AgentMap

The agents map (module doc): the registry's ``schema``, when its last test was recorded (``updated``) and with which Blackbox (``blackbox``), the engine running here (``engine_version``), the prompt-text statement, the layers' and statuses' words, and every agent in the registry's order.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agents` | list of [AgentMapEntry](records.md#agentmapentry) | no | Every coding agent in the map, in the map's order. |
| `blackbox` | text | no | The Blackbox version the map's latest test was recorded with (not necessarily the one running). |
| `engine_version` | text | no | The version of the Blackbox engine running here. |
| `layers` | list of [AgentMapTerm](records.md#agentmapterm) | no | The protection layers and the words that explain each. |
| `prompt_text` | text | no | A sentence saying whether Blackbox records the text of prompts. |
| `schema` | whole number | no | The agents map's format version. |
| `statuses` | list of [AgentMapTerm](records.md#agentmapterm) | no | The coverage statuses and the words that explain each. |
| `updated` | text | no | When the map's latest test was recorded, as YYYY-MM-DD. |

## AgentMapCoverage

One OS × launch mode × protection layer: its ``status`` (in ``status_label`` the words the page shows), and for a tested row the run's ``result``, the agent's and the OS's versions, the date, the Blackbox it ran with and how; ``why`` says why a row is not covered.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agent_version` | text | no | For a tested row, the agent's version it ran with; empty when not recorded. |
| `blackbox` | text | no | For a tested row, the Blackbox version it ran with. |
| `date` | text | no | For a tested row, when it was run, as YYYY-MM-DD. |
| `how` | text | no | For a tested row, how the test was run. |
| `launch` | text | yes | The launch mode this row covers, such as interactive or headless. |
| `layer` | `hooks` \| `sandbox` \| `os` | yes | The protection layer: hooks (the agent's own hooks), sandbox (the agent sandbox) or os (OS-level). |
| `os` | text | yes | The operating system: macos, linux or windows. |
| `os_version` | text | no | For a tested row, the operating system's version; empty when not recorded. |
| `result` | `` \| `pass` \| `partial` \| `fail` | no | For a tested row, how the run came out: pass, partial or fail; empty otherwise. |
| `status` | `tested` \| `covered-untested` \| `not-covered` | yes | tested (run on a real machine), covered-untested (automated tests only) or not-covered. |
| `status_label` | text | no | The status in the words the page shows; a tested row says how its run came out. |
| `why` | text | no | For a row that is not covered, why not. |

## AgentMapEntry

One coding agent of the map: its id and name, how it starts processes, the environment variable that moves its home, its profiles, how its sub-agents are tracked, what is not covered, its sources, scopes, launch modes, hook events and coverage rows, what is installed here (None: not found) and the "newer than tested" notice.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `coverage` | list of [AgentMapCoverage](records.md#agentmapcoverage) | no | One row per operating system, launch mode and protection layer, with its status. |
| `events` | list of [AgentMapEvent](records.md#agentmapevent) | no | Every hook event of the agent, hooked or not. |
| `home_env` | text | no | The environment variable that moves the agent's config home; empty when there is none. |
| `id` | text | yes | The coding agent's id, such as claude-code. |
| `installed` | [AgentMapInstalled](records.md#agentmapinstalled) or null | no | The agent's program found on this machine; null when it was not found. |
| `launch_modes` | list of [AgentMapLaunch](records.md#agentmaplaunch) | no | Every way the agent can be started. |
| `name` | text | no | The coding agent's name as a person reads it. |
| `not_covered` | list of text | no | What Blackbox does not cover for this agent, one sentence each. |
| `processes` | text | no | How the agent starts processes, in a few sentences. |
| `profiles` | [AgentMapProfiles](records.md#agentmapprofiles) | no | Where its profiles live on each operating system. |
| `scopes` | list of [AgentMapScope](records.md#agentmapscope) | no | Every config scope of the agent. |
| `sources` | list of [AgentMapSource](records.md#agentmapsource) | no | The vendor pages this entry was written from. |
| `sub_agents` | text | no | How its sub-agents are tracked, in words. |
| `version_notice` | text | no | A notice when the installed version is newer than every tested one, or when no test run recorded a version; empty otherwise. |

## AgentMapEvent

One hook event of the agent: the Blackbox event ``kind`` it maps to ("" none), whether it is hooked and why not.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `event` | text | yes | The hook event's name in the agent's own words, such as PreToolUse. |
| `hooked` | true or false | no | True when Blackbox hooks this event. |
| `kind` | text | no | The Blackbox event it is read as, such as pre_tool; empty when it maps to none. |
| `why` | text | no | Why the event is not hooked; empty when it is. |

## AgentMapInstalled

The agent's program found on this machine and its version ("" when it gave none).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `path` | text | yes | The path of the agent's program found on this machine. |
| `version` | text | no | The program's version; empty when it gave none. |

## AgentMapLaunch

One way the agent is started (interactive, headless, sdk…): how, whether hooks run there, a note.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `hooks_run` | true or false | no | True when the agent runs its hooks in this mode. |
| `how` | text | no | The command or way the agent is started in this mode. |
| `mode` | text | yes | The launch mode's name, such as interactive, headless or sdk. |
| `note` | text | no | A note on the mode; empty when none. |

## AgentMapProfiles

Where the agent's profiles live on each operating system.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `linux` | text | no | Where the agent's profiles live on Linux. |
| `macos` | text | no | Where the agent's profiles live on macOS. |
| `windows` | text | no | Where the agent's profiles live on Windows. |

## AgentMapScope

One config scope of the agent (user, project, managed…): where it is, whether Blackbox's hooks go there, a note.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `hooked` | true or false | no | True when Blackbox's hooks go in this scope. |
| `note` | text | no | A note on the scope; empty when none. |
| `scope` | text | yes | The config scope's name, such as user, project or managed. |
| `where` | text | no | Where that scope's config file lives. |

## AgentMapSource

A vendor page the agent's row was written from, and when it was read (YYYY-MM-DD).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `read` | text | no | When the page was read, as YYYY-MM-DD. |
| `url` | text | yes | The address of the vendor page the agent's entry was written from. |

## AgentMapTerm

One protection layer (hooks, sandbox, os) or coverage status (tested, covered-untested, not-covered) and the words that explain it.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `id` | text | yes | The layer's id (hooks, sandbox, os) or the status's id (tested, covered-untested, not-covered). |
| `words` | text | no | The words that explain it. |

## AgentMcpServer

One MCP server a profile configures: its name, the file that configures it and how it starts (its command line or URL, redacted).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `launch` | text | no | How it starts: its command line or URL, redacted. |
| `name` | text | yes | The MCP server's name. |
| `source` | text | no | The path of the file that configures it. |

## AgentProblem

What keeps Blackbox's hooks from running in one agent home: its ``kind`` (hooks-off, managed-only, hooks-missing, hook-invalid, unreadable), the ``file`` it is in, in words (``detail``), and whether Blackbox can fix it.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `detail` | text | no | The problem explained in words for the person. |
| `file` | text | no | The path of the file the problem is in. |
| `fixable` | true or false | no | True when Blackbox can fix it itself. |
| `kind` | text | yes | What is wrong: hooks-off, managed-only, hooks-missing, hook-invalid or unreadable. |

## AgentProcess

One process (the owner's): whose it is — the ``agent``, its ``instance`` and ``sub_agent``, the agent process ``agent_pid`` and its project ``folder`` — and what it is: its program ``path``, its code signer (``signer_kind``, ``signer``, ``team``; ``verified`` None when it could not be checked; ``notarised``), whether the kernel runs it in a sandbox and whether its program asks for App Sandbox (None: could not tell).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agent` | text | no | The id of the agent it belongs to; empty when it belongs to none. |
| `agent_pid` | whole number | no | The process id of the agent it belongs to; 0 when not known. |
| `app_sandbox` | true or false or null | no | True when the program asks for App Sandbox; null when that could not be read. |
| `folder` | text | no | The name of the project folder of the session it belongs to; empty when none. |
| `found` | true or false | no | True when the process was found running or belongs to a known agent session. |
| `instance` | text | no | The id of the agent session it belongs to; empty when none. |
| `notarised` | true or false | no | True when the program carries a notarisation ticket. |
| `path` | text | no | The program file the process runs, as the kernel reports it; empty when gone or unreadable. |
| `pid` | whole number | yes | The process id asked about. |
| `sandboxed` | true or false or null | no | True when the kernel runs the process in a sandbox; null when that could not be asked. |
| `signer` | text | no | The signer's name as the signature gives it; empty when none. |
| `signer_kind` | text | no | Who signed the program: apple, app_store, developer_id, development, adhoc, unsigned, invalid, script or unknown. |
| `sub_agent` | text | no | The id of the sub-agent it belongs to; empty when none or not known. |
| `team` | text | no | The signer's team id; empty when none. |
| `verified` | true or false or null | no | True when the signature verified, false when it did not; null when it could not be checked. |

## AgentProfile

One config home of one agent (the owner's: it names folders): its hook config, whether it is the agent's default home, whether Blackbox's hooks are in it, and what keeps them from running there.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agent` | text | yes | The agent's id, such as claude-code. |
| `config` | text | no | The path of the hook config file (or folder) in this home. |
| `default` | true or false | no | True when this is the agent's default config home; false for a moved one. |
| `home` | text | yes | The path of the config home folder. |
| `hooked` | true or false | no | True when Blackbox's hooks are in this home's config. |
| `problems` | list of [AgentProblem](records.md#agentproblem) | no | What keeps Blackbox's hooks from running in this home; empty when nothing does. |

## AgentProfileDetail

What one agent profile (an ``agent`` and its config ``home``, optionally for a ``project`` one of its sessions ran in) actually runs under, read from the real files (the owner's): the ``program``, its ``version`` and code signer (``signature`` in a sentence; ``signer_kind``, ``signer``, ``team``, ``verified`` — None: could not check — and ``notarised``; ``signature_pending``: being checked, ask again), where its sessions are kept (the path only), the flags of its running processes that skip prompts, its instruction files, settings, MCP servers, sub-agent and skill definitions, and the risks those facts make, in sentences.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agent` | text | yes | The agent's id, such as claude-code. |
| `definitions` | list of text | no | The paths of its sub-agent, skill and command definitions. |
| `home` | text | no | The path of the config home folder. |
| `instructions` | list of [AgentInstructionFile](records.md#agentinstructionfile) | no | The instruction files in effect (such as CLAUDE.md or AGENTS.md), with their redacted text. |
| `mcp_servers` | list of [AgentMcpServer](records.md#agentmcpserver) | no | The MCP servers it configures. |
| `name` | text | no | The agent's name as a person reads it. |
| `notarised` | true or false | no | True when the program carries a notarisation ticket. |
| `program` | text | no | The path of the agent's program found on this machine; empty when none was found. |
| `project` | text | no | The project folder read with it, when one of its sessions ran there; empty otherwise. |
| `risks` | list of text | no | The risks these facts make, one sentence each for the person. |
| `running_flags` | list of text | no | The flags of its running processes in this home that skip the person's permission prompts. |
| `sessions_exist` | true or false | no | True when that sessions folder exists yet. |
| `sessions_path` | text | no | Where this home keeps its sessions (the path only; no session is ever opened). |
| `settings` | list of [AgentScopeSettings](records.md#agentscopesettings) | no | Its settings files, per scope. |
| `signature` | text | no | Who signed the program, in one sentence for the person. |
| `signature_pending` | true or false | no | True while the signature is still being checked; ask again for the result. |
| `signer` | text | no | The signer's name as the signature gives it; empty when none. |
| `signer_kind` | text | no | Who signed the program: apple, app_store, developer_id, development, adhoc, unsigned, invalid, script or unknown. |
| `team` | text | no | The signer's team id; empty when none. |
| `verified` | true or false or null | no | True when the signature verified, false when it did not; null when it could not be checked. |
| `version` | text | no | The program's version; empty when not known. |

## AgentProtectAll

What "protect every agent, now and later" did: how many agents it protected, and every error (empty: all done).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `errors` | list of text | no | One message per agent that could not be protected; empty when all were. |
| `protected` | whole number | no | How many agents this protected. |

## AgentProtection

Turn protection for one agent on or off (off waits for the person).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `on` | true or false | yes | True to turn protection on (applies at once); false to turn it off (waits for the person's approval). |

## AgentScopeSettings

One settings file of a profile (``scope`` user or project): its permission mode, allowed and denied tools, the NAMES of its environment overrides, its model, the hooks in it (Blackbox's and others; ``hooks_off``: all hooks switched off), the settings that skip the person's permission prompts and why Blackbox's hooks would not run as written (``unloadable``).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `allowed` | list of text | no | The tools the file allows without asking. |
| `blackbox_hooks` | whole number | no | How many of Blackbox's hooks the file holds. |
| `denied` | list of text | no | The tools the file denies. |
| `env_names` | list of text | no | The names of the environment variables the file sets (never their values). |
| `hooks_off` | true or false | no | True when the file switches every hook off. |
| `model` | text | no | The model the file sets; empty when it sets none. |
| `other_hooks` | whole number | no | How many other hooks the file holds. |
| `path` | text | yes | The settings file's full path. |
| `permission_mode` | text | no | The permission mode the file sets; empty when it sets none. |
| `scope` | text | no | Whose settings these are: user or project. |
| `skips_prompts` | list of text | no | The settings in the file that skip the person's permission prompts. |
| `unloadable` | list of text | no | Why the agent would not run Blackbox's hooks as written in this file; empty when it would. |

## AgentStop

A running agent instance to stop so it restarts with its new permissions (the person confirms it).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `instance` | text | yes | The running agent instance to stop so it restarts with its new permissions. |

## AgentUnprotectedRun

One agent process running now with no Blackbox session (the owner's): its ``pid``, ``agent`` and product ``name``, how it was started (``launch``), its config home (``profile``), when it ``started``, its working ``folder``, and why it counts as unprotected (``reason``, plain words).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agent` | text | yes | The agent's id, such as claude-code. |
| `folder` | text | no | The folder it works in; empty when it could not be read. |
| `launch` | text | no | How it was started, such as interactive, headless, sdk or ide; unknown when it could not be told. |
| `name` | text | no | The agent product's name as a person reads it. |
| `pid` | whole number | yes | The agent process's id. |
| `profile` | text | no | The moved config home found in its environment; empty for the default one. |
| `reason` | text | no | Why it counts as unprotected, in plain words. |
| `started` | number | no | When the process started, in seconds since 1970. |

## AppConnection

One open connection of a program: ``local`` for this machine talking to itself (127.0.0.0/8,::1); the remote address and port; ``in`` when the remote side opened it; ``threat`` names the verified graph's listing of the remote address ("" none); its protocol, bytes and bytes per second; whether the Threat Firewall drops it (``dropped``) and whether the helper cut it in the last ten minutes (``cut``).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `bytes_in` | whole number | no | Bytes received on this connection so far. |
| `bytes_out` | whole number | no | Bytes sent on this connection so far. |
| `cut` | true or false | no | Whether the helper cut a connection to this remote address in the last ten minutes. |
| `direction` | `out` \| `in` | no | Who opened the connection: out when this machine did, in when the remote side did. |
| `dropped` | true or false | no | Whether the Threat Firewall is applied and drops traffic to this remote address. |
| `local` | true or false | no | Whether this is a loopback connection (127.0.0.0/8 or::1), this machine talking to itself. |
| `protocol` | text | no | The transport: tcp4, tcp6, udp4, udp6, or quic4 or quic6 for HTTP/3. |
| `rate_in` | whole number | no | Bytes per second received since the previous reading; 0 for a new connection. |
| `rate_out` | whole number | no | Bytes per second sent since the previous reading; 0 for a new connection. |
| `remote_ip` | text | yes | The address of the other end of the connection. |
| `remote_port` | whole number | no | The port of the other end of the connection. |
| `threat` | text | no | The verified threat graph's listing of the remote address; "" when it is not listed. |

## AppTraffic

One program with open connections: its name, the AI agent it belongs to ("" none), its process, whether it is Blackbox's own, its bytes and bytes per second (internet; loopback apart), and its connections.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agent` | text | no | The AI agent the program belongs to, itself or a parent process; "" when none. |
| `blackbox` | true or false | no | Whether this is one of Blackbox's own processes. |
| `bytes_in` | whole number | no | Internet bytes the program received since it started, loopback traffic left out. |
| `bytes_out` | whole number | no | Internet bytes the program sent since it started, loopback traffic left out. |
| `connections` | list of [AppConnection](records.md#appconnection) | no | The program's open connections. |
| `local_rate_in` | whole number | no | Loopback bytes per second received since the previous reading. |
| `local_rate_out` | whole number | no | Loopback bytes per second sent since the previous reading. |
| `name` | text | yes | The program's name. |
| `pid` | whole number | no | The program's process id. |
| `rate_in` | whole number | no | Internet bytes per second received since the previous reading. |
| `rate_out` | whole number | no | Internet bytes per second sent since the previous reading. |

## Approval

A change held for the person's confirmation (a weakening change). It applies only once they say yes, and only as it was asked.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `body_sha256` | text | no | The SHA-256 (hex) of the exact request body held; a companion app's signed answer covers it. |
| `expires_at` | number | no | When it expires if nobody answers, in seconds since 1970 (UTC); 0 when unknown. |
| `id` | text | yes | The held change's id. |
| `reasons` | list of text | no | Each reason the change turns protection down, as the person is shown them. |
| `route` | text | no | The route the held change was sent to; empty once it is no longer held. |
| `state` | `waiting` \| `approved` \| `denied` \| `expired` | no | Where it stands: waiting for the person, approved, denied or expired. |
| `summary` | text | no | Every reason the change turns protection down, joined into one line. |

## ApprovalAnswer

A companion app's signed answer to a held change (the proof is made with its paired key).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `approve` | true or false | yes | True to approve the held change, false to deny it. |
| `proof` | text | yes | The companion app's HMAC-SHA256 signature of the answer, made with its paired key. |

## ApprovalChallenge

``blackbox approve``'s one-time challenge for one held change: the person confirms it from their own terminal when root writes *nonce* into *folder* (the root-owned folder the engine checks).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `folder` | text | yes | The root-owned folder the engine checks for the nonce. |
| `nonce` | text | yes | A one-time value the person writes, as root, into the folder to confirm the change. |

## Ask

An agent asked for a permission it does not have; the person answers it. ``detail`` is text the person must read before answering (empty for most). ``answers`` are the ones to offer, ``default`` the one to suggest, and ``project_choice`` the project a lasting allow (``agent``, ``all``) may be kept to ("" when none). The OWNER's alone ("" for an agent reading or opening its own ask): the permission's ``name`` and what allowing it can ``cost``, the asker's product name (``agent_name``), the ``project`` it asked in and File Shield's sentence for the person (``text``: "Codex in ~/shop wants to use Docker.", the host or item asked for quoted and capped).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agent` | text | yes | The agent that asked for the permission. |
| `agent_name` | text | no | The asking agent's product name; empty for any caller but the owner. |
| `answers` | list of [AskChoice](records.md#askchoice) | no | The answers to offer the person, each with its words. |
| `asked_at` | number | no | When the agent asked, in seconds since 1970 (UTC). |
| `capability` | text | yes | The permission the agent wanted but does not have. |
| `cost` | text | no | What allowing it can cost the person; empty for any caller but the owner. |
| `default` | text | no | The answer to suggest (once, agent, all or deny); empty when none is suggested. |
| `detail` | text | no | The sentence the person should read before answering; empty when there is none. |
| `id` | text | yes | The ask's id; send it back with the person's answer. |
| `name` | text | no | The permission's plain name; empty for any caller but the owner. |
| `project` | text | no | The project the agent asked in; empty for any caller but the owner. |
| `project_choice` | text | no | The project a lasting allow (agent or all) may be kept to; empty when none. |
| `state` | `waiting` \| `allowed` \| `denied` \| `expired` | no | Where the ask stands: waiting for the person, allowed or denied (expired is in the contract but never set today). |
| `text` | text | no | The sentence for the person about the ask, the asked item quoted and capped; empty for any caller but the owner. |
| `what` | text | no | What the agent was doing when it asked; empty when it did not say. |

## AskAnswer

The person's answer to an ask: allow this ``once``, for this ``agent`` type, for ``all`` agents, ``always`` (this agent in this project: an older client's answer), or ``deny``. ``project``: keep an ``agent`` or ``all`` allow to the ask's project (``Ask.project_choice``). Every allow waits for the person; deny applies at once.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `answer` | `once` \| `agent` \| `all` \| `always` \| `deny` | yes | Allow once, for this agent type, for all agents, always (this agent in this project, older clients), or deny. |
| `project` | true or false | no | True to keep an agent or all allow to the ask's project only. |

## AskChoice

One answer a person is offered for an ask, in the words every client shows: ``once``, ``agent`` (this agent type), ``all`` (every agent) or ``deny``.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `choice` | `once` \| `agent` \| `all` \| `deny` | yes | The answer: once (this time only), agent (this agent type), all (every agent) or deny. |
| `label` | text | no | The words to show the person for this answer. |

## AskHeldBack

A permission Blackbox stopped asking an agent instance about after several denials (it refuses them until ``until``): one line for the person, never another question.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agent` | text | no | The agent whose requests Blackbox stopped asking about. |
| `asked` | whole number | no | How many targets the instance has asked for under this permission in all (a count). |
| `capability` | text | no | The permission Blackbox stopped asking about for that instance. |
| `instance` | text | no | The agent instance (one running copy of the agent) it stopped asking about. |
| `text` | text | no | One line for the person saying what was held back, shown instead of more questions. |
| `until` | number | no | When Blackbox starts asking again, in seconds since 1970; until then the requests are refused. |

## AskRequest

What an agent asks for: one capability, what it is for, and why.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `capability` | text | yes | The permission the agent asks for. |
| `reason` | text | no | Why the agent needs it, in its own words; empty when it does not say. |
| `what` | text | no | What the agent wants it for; empty when it does not say. |

## AttachedAgent

One Hermes or OpenClaw agent as the coverage bar names it: its ``kind``, its folder (``target``) and a ``label`` for people ("Hermes · coder", "OpenClaw"); ``seq`` and ``at``: for one the sweep protected by itself, its place in that list (rising by one each time) and when (0 otherwise).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `at` | number | no | For an agent protected automatically, when, in seconds since 1970; 0 otherwise. |
| `kind` | text | yes | The agent's kind: hermes or openclaw. |
| `label` | text | no | A name for people, such as Hermes · coder or OpenClaw. |
| `seq` | whole number | no | For an agent protected automatically, its place in that list (rising by one each time); 0 otherwise. |
| `target` | text | no | The agent's home or workspace folder. |

## AutoBlock

Whether the automatic block is in force now, and ``because`` of what (``ssh-access``: SSH access's level puts it in force, so it can not be switched off here).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `because` | text | no | Why it acts: switch (its own switch), ssh-access (SSH access's level, so it can not be switched off), or empty when off. |
| `in_force` | true or false | no | Whether the automatic block acts now, by its own switch or because SSH access requires it. |

## Battery

The battery: how full (percent), whether it is plugged in, and the seconds left (None when it can not tell).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `percent` | number | no | How full the battery is, in percent. |
| `plugged` | true or false | no | Whether the machine is plugged in to power. |
| `seconds_left` | whole number or null | no | Seconds of battery left; null when the system can not tell (for example while charging). |

## BlockedAddress

One address blocked from logging in: which, why, and until when (seconds since the epoch; 0: until unblocked).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `ip` | text | yes | The IP address refused inbound. |
| `reason` | text | no | Why it is blocked, in words (for example "blocked by you" or "5 failed logins"). |
| `until` | number | no | When the block ends by itself, in seconds since 1970. |

## BlockedName

A name the helper refused: the name, which list refused it (``verified``, the public ``lists``, the person's ``block``), how many times, and when (the latest).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `at` | number | no | When it was last refused, in seconds since 1970 (for a recent-blocks row, that report's time). |
| `count` | whole number | no | How many times it was refused (for a recent-blocks row, the count that report gave). |
| `domain` | text | yes | The domain name that was refused. |
| `list` | text | no | Which list refused it: verified (the threat graph), lists (a public blocklist) or block (the person's own). |

## BruteForce

The automatic block of addresses that fail to log in: on or off, after how many failures within how many minutes, for how many minutes.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `block_minutes` | whole number | no | How long, in minutes, an address the automatic block catches stays blocked. |
| `enabled` | true or false | no | Whether the automatic block of addresses that keep failing to log in is switched on. |
| `failures` | whole number | no | How many failed logins from one address, within the window, block that address. |
| `window_minutes` | whole number | no | How far back, in minutes, failed logins are counted. |

## CataloguePermission

One permission as the card sets it: what it unlocks, what the agent meets while it is blocked, what relaxing it can cost, its strict ``default``, the ``modes`` it may take and the ``mode`` in force for the scope; ``set_here`` when a rule for exactly that scope decides it (the card then offers the wider setting). ``applies`` "now" or "after restart", said in words in ``applies_line``. A permission that is not ``controllable`` yet says why in ``note``. ``ports``: it takes a list of ports (``local-ports``: the localhost ports still reachable while it is blocked, set with ``PermissionChange.ports``).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `applies` | `now` \| `after restart` | no | When a change takes effect: now, or after restart (the agent must restart). |
| `applies_line` | text | no | When a change takes effect, said as a sentence. |
| `controllable` | true or false | no | False when the permission can not be set on this machine yet; note says why. |
| `cost` | text | no | What allowing the permission can cost the person. |
| `default` | `block` \| `ask` \| `allow` | no | The mode the permission has when nobody set one: block, ask or allow. |
| `id` | text | yes | The permission's id, the name a rule uses for it. |
| `mode` | `block` \| `ask` \| `allow` | no | The mode in force for the scope shown: block (refused), ask (the person answers) or allow. |
| `modes` | list of text | no | The modes this permission may take (block, ask, allow). |
| `name` | text | yes | The permission's name as the person reads it. |
| `note` | text | no | Why the permission is not controllable here; empty when it is. |
| `ports` | true or false | no | True when the permission takes a list of local ports that stay reachable while it is blocked. |
| `set_here` | true or false | no | True when a rule for exactly this scope decides the mode, so clearing it falls back to the wider setting. |
| `unlocks` | text | no | What an agent can do when the permission is allowed. |
| `when_blocked` | text | no | What the agent meets while the permission is blocked. |

## CategoryChange

One detection category to change, by its ``key``; a field left out stays as it is. Turning a category off, or raising the severity it flags from, waits for the person.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `enabled` | true or false or null | no | Turn the category on or off; null leaves it as it is, and off waits for the person's approval. |
| `key` | text | yes | The id of the detection category to change. |
| `min_severity` | text or null | no | The new lowest severity it flags (info to critical); null leaves it, and raising it waits for the person. |

## CategorySetting

One detection category's policy: its ``key`` (``injection``, ``escalation``, … — its name on the screen is in ``Settings.category_labels``), whether it is ``enabled`` and the lowest severity it flags (``min_severity``).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `enabled` | true or false | no | Whether this detection category is checked at all. |
| `key` | text | yes | The detection category's id, such as injection or escalation; its screen name is in category_labels. |
| `min_severity` | `info` \| `low` \| `medium` \| `high` \| `critical` | no | The lowest severity this category flags: info, low, medium, high or critical. |

## CheckRequest

An action to judge: the tool and its arguments as the agent would run it. ``args`` is the one free-form object in the contract, because every tool has its own arguments. ``agent`` is the label a developer's own agent gives itself (always ``custom:<name>``; the engine binds it to the calling program on first use and never lets it name a catalogue agent).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agent` | text or null | no | Your own agent's label, always custom:<name>; null to be judged as the calling program. |
| `args` | object | no | The tool's arguments exactly as the agent would pass them, as a JSON object. |
| `cwd` | text | no | The folder the action would run in; empty when it has none. |
| `tool` | text | yes | The name of the tool the agent wants to call. |

## CommunityStanding

What the community tier says of one identifier: its ``stage`` (Blackbox's closed word: how far the reports went) and ``stage_reason``, its ``enforcement`` (community rules only flag), how many ``reporters`` it has, and when THIS node first and last saw a report (``first_seen``, ``last_seen``: epoch seconds; None when unknown). The words come from reports other people sent: control characters are stripped and each is capped.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `enforcement` | text | no | What the community rule does: monitor (records only) or flag; community rules never block. |
| `first_seen` | number or null | no | When this machine first saw a report of it, in seconds since 1970; null when unknown. |
| `last_seen` | number or null | no | When this machine last saw a report of it, in seconds since 1970; null when unknown. |
| `reporters` | whole number | no | How many reporters reported this identifier (a count). |
| `stage` | text | no | How far the community's reports went: reported, held, corroborated, deferred, rejected, revoked or expired. |
| `stage_reason` | text | no | Why the identifier is at that stage, in words (from other people's reports, cleaned and capped). |

## CommunityStats

The community tier as this node holds it: its threats (``community_threats``), those 2 or more reporters corroborate (``corroborated_2plus``), the ones first and last seen in the last day (``new_today``, from this node's own observations, never a reporter's clock), how many machines contribute (``contributing_agents``, distinct verified signers; None with no graph set), this node's standing with the graph as a sentence (``join_text``, ``admission_text``; None with no graph set) and whether it shares its own reports (``sharing_enabled``: read only here; only the person turns sharing on).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `admission_text` | text or null | no | A sentence on whether this machine is admitted to the community graph; null when no graph is set up. |
| `community_threats` | whole number | no | How many threats the community tier holds on this machine (a count). |
| `contributing_agents` | whole number or null | no | How many distinct verified signers sent reports; null when no threat graph is set up. |
| `corroborated_2plus` | whole number | no | How many community threats two or more reporters have reported (a count). |
| `join_text` | text or null | no | A sentence on whether this machine is connected to the community graph; null when no graph is set up. |
| `new_today` | whole number | no | How many community threats this machine first and last saw within the last 24 hours (a count). |
| `sharing_enabled` | true or false | no | True when the person has turned on sharing this machine's own reports; read-only here. |

## ConnectedAgent

One card of the agents screen's Connected agents strip (the owner's): the agent's ``kind``, its ``folder`` and a ``label`` ("" for a local agent with no protected folder), whether it is ``active`` now, how many ``findings`` it has, whether it is ``local``, and whether it is the Hermes home Blackbox runs in (``blackbox_host``) or the one the dashboard manages. Never the node's wallet address or community counts.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `active` | true or false | no | True when Blackbox's local logs hold any activity or finding from this agent (no time limit), or its own backend runs now. |
| `blackbox_host` | true or false | no | True for the Hermes home Blackbox itself is loaded in. |
| `dashboard_managed` | true or false | no | True for the Hermes profile the dashboard runs and manages. |
| `findings` | whole number | no | How many rows the local findings log holds for this agent, counted over its newest 50,000 rows. |
| `folder` | text | no | The agent's protected home or workspace folder; empty when it has none. |
| `kind` | text | yes | The agent's kind, such as hermes or openclaw. |
| `label` | text | no | The folder's name, as the card shows it; empty for a local agent with no protected folder. |
| `local` | true or false | no | True when the agent runs on this machine. |

## ConversationTurn

One turn of the conversation around a finding.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `role` | `user` \| `assistant` \| `system` \| `tool` | no | Who spoke: the user, the assistant, the system or a tool. |
| `text` | text | no | What was said, with known secrets removed (at most 3,000 characters). |

## DeliveredCursor

Where the delivered cursor is now: it moves forward only, and never past the feed's top.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `delivered` | whole number | no | The seq up to which the feed is shown now; it only moves forward and never past the feed's top. |

## DeliveredMark

The feed is shown up to *seq*.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `seq` | whole number | yes | The seq of the last notice shown. |

## DiskUse

One mounted disk: where it is mounted, how full it is (percent), and its size, used and free space (bytes).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `free` | whole number | no | The space free on the disk, in bytes. |
| `mount` | text | yes | Where the disk is mounted, such as /. |
| `percent` | number | no | How full the disk is, in percent. |
| `total` | whole number | no | The disk's size, in bytes. |
| `used` | whole number | no | The space used on the disk, in bytes. |

## EnforcerStatus

The system protection helper as it last reported (each protection ``*_active`` only while the person's settings want it AND a fresh report says it is in effect, never a saved flag): installed, running, DNS Shield, the firewall, the cut, SSH lockdown and the remote lock in force; why a protection is not applied (``errors``: protection -> the helper's words); whether pf is really enabled and the resolver answers (None: the helper did not say); connections cut in all; when it reported (None: never); and its counts: DNS queries, firewall drops and names refused in all.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `blocked_total` | whole number | no | How many domain name lookups have been refused in all. |
| `cut_active` | true or false | no | Whether cutting malicious connections is wanted and a fresh helper report says it is in effect. |
| `cut_total` | whole number | no | How many connections have been cut in all. |
| `dns_active` | true or false | no | Whether DNS Shield is wanted and a fresh helper report says it is in effect. |
| `errors` | map of text to text | no | Why a wanted protection is not applied: protection name to the helper's words; empty when none. |
| `firewall_active` | true or false | no | Whether the threat firewall is wanted and a fresh helper report says it is in effect. |
| `firewall_dropped` | whole number | no | Packets (not connections) the helper's firewall rules dropped, its live counter; 0 while the firewall is off. |
| `installed` | true or false | no | Whether the system protection helper is installed. |
| `pf_enabled` | true or false or null | no | Whether the system packet filter is really enabled; null when the helper did not say. |
| `queries` | whole number | no | How many DNS queries the helper has answered in all. |
| `remote_lock_active` | true or false | no | Whether the remote-access lock is in effect, by a fresh helper report. |
| `reported_at` | number or null | no | When the helper last reported, in seconds since 1970; null when it never has. |
| `resolver_ok` | true or false or null | no | Whether Blackbox's DNS resolver answers; null when the helper did not say. |
| `running` | true or false | no | Whether the helper is running, by a fresh report. |
| `ssh_lockdown_active` | true or false | no | Whether SSH lockdown is wanted and a fresh helper report says it is in effect. |

## ErrorBody

Why a request failed: a stable ``code``, words for people, a help page and the request's id. ``param``: the request field refused, for ``invalid_request`` ("scope.folder", "rules[2]"; "" when no one field is).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `code` | `engine_unavailable` \| `engine_starting` \| `engine_identity_unproven` \| `engine_too_old` \| `not_authorized` \| `scope_refused` \| `agent_cannot_change` \| `read_only_view` \| `caller_unverified` \| `agent_not_trusted` \| `approval_denied` \| `approval_expired` \| `not_found` \| `invalid_request` \| `query_limit` \| `too_large` \| `rate_limited` \| `graph_unavailable` \| `internal` \| `conversation_text_off` \| `idempotency_key_reused` \| `addon_unavailable` | yes | A stable error code that says why the request failed; each has its own help page. |
| `details` | map of text to text | no | Extra facts about the failure as text pairs; empty when there are none. |
| `doc_url` | text | no | The help page for this error code. |
| `message` | text | no | Why it failed, in words for people. |
| `param` | text | no | For invalid_request, the request field refused (such as rules[2]); empty when no one field is. |
| `request_id` | text | no | The request's id, to quote when looking for it in the logs. |
| `retryable` | true or false | no | True when the same request may succeed if sent again later. |

## Event

One thing that happened, in order. ``cursor`` resumes after it; ``ref`` names what it is about (a finding, an ask, an approval, a shield). A ``gap`` event says events from ``gap_from`` to ``gap_to`` can no longer be read — never a silent skip.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `at` | number | no | When it happened, in seconds since 1970 (UTC). |
| `cursor` | text | yes | Where this event sits in the log; pass it back to read the events after it. |
| `gap_from` | text or null | no | For a gap event, the first cursor that can no longer be read; null otherwise. |
| `gap_to` | text or null | no | For a gap event, the last cursor that can no longer be read; null otherwise. |
| `kind` | `finding` \| `verdict.blocked` \| `ask.waiting` \| `ask.answered` \| `approval.waiting` \| `approval.done` \| `shield.changed` \| `protection.changed` \| `health.changed` \| `gap` | yes | What happened: today the engine sends finding (a new finding) and gap (events were lost); the contract's other kinds are reserved. |
| `ref` | text | no | For a finding, the threat's identifier (as in Finding.id); empty for a gap. |
| `summary` | text | no | A short line saying what happened. |

## ExportedInstance

One instance of the person's agent history export (``settings.export_history``): the instance as the owner sees it and its timeline, oldest first (at most 500 entries, as the dashboard's export holds). Never a prompt's text: a kept prompt is read by its entry's ``entry_id`` (``agents.kept_prompt``), behind the person's own switch.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `actions` | list of [AgentAction](records.md#agentaction) | no | Its timeline, oldest first, at most 500 entries; never a prompt's text. |
| `instance` | [AgentInstance](records.md#agentinstance) | yes | The instance as the machine's owner sees it. |

## ExposedListener

A program listening for connections: protocol, address and port, the program and its process, the service the port is known as ("" none), how risky and why, who signed it (None: not read or none), since when (None: not known), whether it is Blackbox's own, and whether it claims to be Blackbox's without being it.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `address` | text | no | The local IP address it listens on (a wildcard address means every network). |
| `claims_own` | true or false | no | True when it looks like Blackbox's own threat-graph node but Blackbox cannot prove it is. |
| `first_seen` | number or null | no | When Blackbox first saw it listening, in seconds since 1970; null when not known. |
| `own` | true or false | no | True only for Blackbox's own dashboard process. |
| `pid` | whole number | no | The listening program's process id. |
| `port` | whole number | no | The local port it listens on. |
| `program` | text | no | The listening program's path or name. |
| `protocol` | text | no | The socket's protocol: tcp4, tcp6, udp4 or udp6. |
| `risk` | `critical` \| `high` \| `medium` \| `checking` \| `low` | no | How risky it is: critical, high, medium or low; checking while its signature is still being read. |
| `service` | text | no | The service this port is commonly known as (Blackbox (this protection) for Blackbox's dashboard); empty when none. |
| `signature` | [ProgramSignature](records.md#programsignature) or null | no | Who signed the program; null when not read yet or no signature was found. |
| `why` | text | no | Why it has that risk, in one sentence. |

## ExposureView

What is exposed on this machine, from the helper's latest system report: ``watching`` False when there is none (then nothing else is filled), when it was taken, the listeners, the startup items and the tamper look.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `listeners` | list of [ExposedListener](records.md#exposedlistener) | no | The programs listening for connections, riskiest first. |
| `startup` | list of [StartupItem](records.md#startupitem) | no | The things that start by themselves, riskiest first. |
| `tamper` | [TamperStatus](records.md#tamperstatus) or null | no | The look at network settings that could be tampered with; always present, never null. |
| `updated_at` | number or null | no | When the helper's report was taken, in seconds since 1970; null when none. |
| `watching` | true or false | no | Whether a fresh report from the system protection helper is in hand; when false nothing else is filled. |

## FailedLogin

One address that failed to log in lately: how many times, as which users, and when last.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `count` | whole number | no | How many failed logins came from it in the last few minutes. |
| `ip` | text | yes | The IP address that failed to log in. |
| `last` | number | no | When its latest failed login happened, in seconds since 1970. |
| `users` | list of text | no | The user names it tried (at most five). |

## FileChange

One change the system protection helper saw: a file ``created``, ``modified``, ``removed``, ``renamed`` or ``changed``, or an access the OS sandbox ``denied``; under which protected ``item`` or watched folder (``scope``). ``cursor`` orders changes: read on from the last one. ``program`` is "" when the OS can not say.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `at` | number | yes | When the change happened, in seconds since 1970. |
| `cursor` | text | yes | The change's place in order, as text; pass the last one you read to read on from there. |
| `item` | text | yes | The protected item or watched folder the change falls under. |
| `kind` | `created` \| `modified` \| `removed` \| `renamed` \| `changed` \| `denied` | yes | The change: "created", "modified", "removed", "renamed", "changed", or "denied" (the sandbox refused an access). |
| `path` | text | yes | The absolute path of the file that changed. |
| `program` | text | no | The program that made the change; empty when the system cannot say (only refusals name it). |
| `scope` | `protected` \| `watched` | yes | "protected" when it is inside a protected item, "watched" when it is inside a watched folder. |

## FileRefusal

One refusal: when, what kind, the protected ``item`` and the ``path`` asked for, the ``route`` it was reached by, the agent, its tool and the decision, and the agent ``instance`` (and ``sub_agent``) it belongs to ("" unknown).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agent` | text | no | The agent that was refused; empty when not known. |
| `at` | number | yes | When the agent was refused, in seconds since 1970. |
| `decision` | text | no | What Blackbox decided: "block" (refused) or "flag" (let through and marked). |
| `instance` | text | no | The running agent instance the refusal belongs to; empty when not known. |
| `item` | text | yes | The protected item the agent reached for, as the person wrote it. |
| `kind` | text | yes | What was caught: "file-hit", "folder-hit" or "protected-mention" (a prompt named a protected item). |
| `path` | text | yes | The path the agent asked for; filled for every refusal except a prompt that only named the item. |
| `route` | text | no | How the item was reached, such as "read", "copy", "write", "mention" or "sandbox". |
| `sub_agent` | text | no | The sub-agent the refusal belongs to; empty when none or not known. |
| `tool` | text | no | The tool the agent called; empty when none. |

## Finding

One thing Blackbox found in an action: what kind, how severe, which rule tier, and what to do.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `advice` | text | no | What the agent can do instead, written by Blackbox for its own rules; empty when there is nothing to add. |
| `after_install` | true or false | no | True when an install that had already happened set it off. |
| `agent` | text | no | The agent that made the call, such as claude-code or hermes. |
| `at` | number or null | no | When it was found, in seconds since 1970 (UTC); null when the record has no time. |
| `blocking` | true or false | no | In a verdict, true when this finding is a reason the call is blocked. |
| `category` | text | yes | What kind of threat it is, such as injection, escalation, dependency, fileaccess or skill. |
| `confirmed` | true or false | no | True when the verified threat graph confirms it; only confirmed findings may block. |
| `decision` | text | no | What the hook decided, block or flag; empty for older records. |
| `event` | text | no | The hook event it was met in, such as pre_tool_call. |
| `evidence` | text | no | The line of evidence around the match, with secrets removed and cut to 2,000 characters. |
| `fields` | map of text to text | no | The detector's small extra facts as text pairs, with secrets removed (at most 32). |
| `folder` | text | no | The folder the agent was working in; empty when unknown. |
| `found_in` | text | no | Where an injection was met: in-fetched-page, in-tool-output, in-user-prompt or in-skill; empty otherwise. |
| `host_agent` | text | no | The named agent inside its host program (agent is the host); empty when none is named. |
| `id` | text | yes | The threat's identifier; every time the same threat is met shares it (see occurrence for one sighting). |
| `key` | text | no | The key a screen groups by: one threat, however many detector rows share it. |
| `kind` | text or null | no | The threat record's type, such as malware, vulnerability, historical or flag-only; null when unset. |
| `matched` | text | no | The exact value that matched, with secrets removed and cut to 512 characters. |
| `occurrence` | text | no | This one sighting's id (128 random bits, hex); empty in records written before it existed. |
| `project` | text | no | The workspace the finding's row belongs to (for a Hermes row, the Hermes home); the agent's working folder is in folder. |
| `rank` | whole number | no | Which of the rows sharing a key stands for the threat on screen; the highest wins. |
| `rule` | text | no | The id of the graph rule that matched; empty for a built-in check and for any caller but the owner. |
| `session` | text | no | The agent session the call belonged to; empty when unknown. |
| `severity` | `info` \| `low` \| `medium` \| `high` \| `critical` | yes | How serious it is, from least to most: info, low, medium, high or critical. |
| `source` | `public` \| `community` \| `heuristic` \| `custom` \| `llm` \| `secret` \| `engine` \| `helper` \| `` | no | Where the rule came from: public, community, heuristic, custom, llm (the AI reviewer), secret, engine or helper; empty for any caller but the owner. |
| `tier` | `verified` \| `community` \| `heuristic` \| `custom` \| `local` | no | Which rules matched: verified (Umanitek's checked graph; may block), community (only flags), heuristic (a built-in guess), custom (a rule on this machine) or local (Blackbox's own checks). |
| `title` | text | no | A short human-readable name for what was found. |
| `tool` | text | no | The name of the agent's tool whose call the finding was met in; empty when none. |
| `tool_call_id` | text | no | The id of the one tool call it was met in; empty when the record names none. |

## FindingConversation

One finding occurrence. ``conversation``, ``tool_input`` and ``tool_result`` (what the tool answered) are filled only when asked for (``include=conversation``) and allowed; ``included`` says which it was, and ``truncated`` that the kept text was cut short when it was recorded.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `conversation` | list of [ConversationTurn](records.md#conversationturn) | no | The turns around the finding; empty unless included. |
| `finding` | [Finding](records.md#finding) | no | The finding this sighting is of. |
| `included` | true or false | no | True when the conversation was asked for and allowed, so the fields below are filled. |
| `tool_input` | text | no | The tool call's input, with secrets removed; empty unless included. |
| `tool_result` | text | no | What the tool answered, with secrets removed; empty unless included. |
| `truncated` | true or false | no | Always false today: nothing marks kept text as cut short; text cut at its size limit ends with...[truncated] instead. |

## FolderClear

Remove one folder rule — by its path and scope, or a stored row that can not be read by its ``row`` id.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agent` | text | no | The agent of the rule to remove; empty means the every-agent rule. |
| `path` | text | no | The folder of the rule to remove. |
| `project` | text | no | The project folder of the rule to remove; empty means the every-project rule. |
| `row` | text | no | Instead of the fields above, the id of a stored row that can not be read; empty otherwise. |

## FolderRule

A folder kept from agents in one scope: ``none`` (no read, no write) or ``read`` (read only).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `access` | `none` \| `read` | yes | What agents may do there: none (no read, no write) or read (read only). |
| `agent` | text | no | The agent the rule is for; empty means every agent. |
| `path` | text | yes | The folder kept from agents. |
| `path_shown` | text | no | The path with any hidden characters written as their code; empty when it holds none. |
| `project` | text | no | The project folder the rule is for; empty means every project. |
| `project_shown` | text | no | The project with any hidden characters written as their code; empty when it holds none. |

## FolderSet

Keep a folder from agents in one scope (``agent`` and/or ``project``; "" = every one): ``none`` (no read, no write) or ``read`` (read only). A new rule and a narrowing (read -> none) apply at once; a widening (none -> read) waits for the person.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `access` | `none` \| `read` | yes | What agents may do there: none (no read, no write) or read (read only); widening waits for the person. |
| `agent` | text | no | The agent the rule is for; empty means every agent. |
| `path` | text | yes | The folder to keep from agents. |
| `project` | text | no | The project folder the rule is for; empty means every project. |

## Freeze

Freeze this machine now, at the trusted level: only approved SSH keys and the organisation's addresses stay reachable, and the person can lift it themselves (``shields.network.unfreeze``, which waits for them). *reason* is shown with the freeze ("" says it was frozen by the person); *auto_release_seconds* lifts it by itself after that long (0 never). A full freeze, which only the organisation can lift, is never a client's.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `auto_release_seconds` | whole number | no | Seconds after which the freeze lifts by itself; 0 never. |
| `reason` | text | no | Why the machine is frozen, shown with the freeze; empty says the person froze it. |

## FreezeStatus

Whether this machine is frozen, since when and why; at which ``level`` (``trusted``: only approved keys and the organisation's addresses), by which ``organisation`` ("" the person's own), whether it is ``in_effect`` now, and when it lifts by itself (``auto_release_at``, unix seconds; None when it does not). The owner freezes at the trusted level (``shields.network.freeze_machine``) and lifts a freeze (``shields.network.unfreeze``).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `auto_release_at` | number or null | no | When the freeze lifts by itself, in seconds since 1970; null when it does not. |
| `frozen` | true or false | no | True when this machine is frozen. |
| `in_effect` | true or false | no | True when the system protection helper has measured the freeze as in force now. |
| `level` | text | no | "trusted" (the person can lift it) or "full" (only the organisation can lift it); empty when not frozen. |
| `organisation` | text | no | The organisation that froze the machine; empty when the person froze it or it is not frozen. |
| `reason` | text | no | Why the machine was frozen, in words; empty when it is not frozen. |
| `since` | number or null | no | When the freeze started, in seconds since 1970; null when the machine is not frozen. |

## GraphCount

How many rows of a graph page's whole filtered result have one ``name`` (a category or an ecosystem).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `count` | whole number | no | How many rows of the whole filtered result have this category or ecosystem. |
| `name` | text | yes | The category or ecosystem this count is for. |

## GraphPage

One page of a threat-graph tier (``public`` or ``community``): its ``rows`` from ``offset`` (at most ``limit``), the ``total`` of the whole filtered result, whether more follow (``partial``), and that result's ``category_totals`` and ``ecosystem_totals``. ``live_unavailable`` says why the public tier's live part (its dependency and indicator tiers, read from the node's store) is missing ("" when it answered), and ``total_capped`` that a search stopped counting at its cap (read the total as "this many or more").

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `category_totals` | list of [GraphCount](records.md#graphcount) | no | Row counts per category over the whole filtered result. |
| `ecosystem_totals` | list of [GraphCount](records.md#graphcount) | no | Row counts per package ecosystem over the whole filtered result. |
| `limit` | whole number | no | The most rows this page could carry. |
| `live_unavailable` | text | no | Why the public tier's part read live from the node is missing; empty when it answered. |
| `offset` | whole number | no | The position in the whole result of this page's first row, counted from 0. |
| `partial` | true or false | no | True when more rows follow after this page. |
| `rows` | list of [GraphRow](records.md#graphrow) | no | This page's threats, in order. |
| `tier` | `public` \| `community` | no | Which tier this page is from: public (the verified graph) or community. |
| `total` | whole number | no | How many rows the whole filtered result holds, across all pages. |
| `total_capped` | true or false | no | True when a search stopped counting at its cap, so read total as that many or more. |

## GraphRow

One threat of a graph page: its ``identifier``, ``category`` (always from the identifier), ``severity`` and ``name``; a community row also its ``stage`` and ``stage_reason``, its ``enforcement`` and how many reporters (``reporter_count``). Community text is other people's: sanitised and capped. Never a rule's pattern.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `category` | text | no | The threat's category, taken from its identifier (dependency, ioc, injection and so on). |
| `enforcement` | text | no | Community rows only: monitor (records only) or flag, as community rules never block; empty for other rows. |
| `identifier` | text | yes | The threat's identifier, the key that names its rule. |
| `name` | text | no | The threat's name as the graph gives it. |
| `reporter_count` | whole number | no | Community rows only: how many reporters reported it; 0 otherwise. |
| `severity` | text | no | The threat's severity, such as low, medium, high or critical. |
| `stage` | text | no | Community rows only: how far its reports went (reported, held, corroborated and so on); empty otherwise. |
| `stage_reason` | text | no | Community rows only: why it is at that stage, in words; empty otherwise. |

## GraphState

The threat graph as Network Shield uses it: ``ready`` (lists in hand and the graph answering), ``reachable`` (None: not asked yet), ``loading`` (no lists yet), ``keeping_last_lists`` (the graph does not answer, so the lists last applied stay), ``syncing``, ``complete`` (the whole graph read), and how many domains and addresses it lists.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `complete` | true or false | no | True once the whole graph has been downloaded and read. |
| `domains` | whole number | no | How many domains the threat graph lists. |
| `ips` | whole number | no | How many IP addresses the threat graph lists. |
| `keeping_last_lists` | true or false | no | True when the graph does not answer, so the lists last applied stay in use. |
| `loading` | true or false | no | True while no lists have been read from the graph yet. |
| `reachable` | true or false or null | no | Whether the threat graph answers now; null when not asked yet. |
| `ready` | true or false | no | Whether blocklists from the threat graph are in hand and the graph is not known to be down. |
| `syncing` | true or false | no | True while this machine is still downloading the threat graph. |

## GraphSyncProgress

Each tier's sync progress: the verified graph (``public``) and the community's reports (``community``, live on its own: a pulse can change it with no verified sync at all).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `community` | [TierProgress](records.md#tierprogress) or null | no | The community reports' sync progress, which can change without any verified sync; null when unread. |
| `public` | [TierProgress](records.md#tierprogress) or null | no | The verified threat graph's sync progress; null when it could not be read. |

## Health

The engine's coarse health, readable by any local program: on, degraded or off, what it serves and where its home is. ``proof`` answers a ``nonce`` (the client's check that it is the recorded engine).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `api` | text | no | The API version the engine serves, such as v1. |
| `engine_version` | text | no | The Blackbox engine's version number. |
| `home` | text | no | The path of the Blackbox home folder this engine serves. |
| `instance_id` | text | no | A random id for this run of the engine; it changes every time the engine starts. |
| `proof` | text or null | no | Hex HMAC-SHA256 over the proof context, your nonce, the engine's port and instance_id, under a key derived from the owner key; null with no nonce. |
| `state` | `on` \| `degraded` \| `off` | yes | on when the engine answered; off when the client found no engine answering; degraded is in the contract but never sent today. |

## HookAnswer

The engine's answer to one agent hook event (the hook runner's ``hooks.event``): ``decision`` is ``block`` for an action stopped (``message`` says why, for the agent), ``flag`` or ``allow`` otherwise (empty when the event decides nothing); ``note`` is what an agent is told after a tool ran; ``recorded`` whether the event was recorded as that agent's (only an event from its own hook runner is).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `decision` | text | no | block when the action is stopped, flag or allow otherwise; empty when the event decides nothing. |
| `message` | text | no | For a block, why, in words for the agent; empty otherwise. |
| `note` | text | no | What the agent is told after a tool ran; empty when there is nothing to tell. |
| `recorded` | true or false | no | True when the event was recorded as that agent's, which only its own hook runner can do. |

## Job

A long call (a sync, a rescan) running in the engine; ask it again by ``id`` until it is done. *progress*: how far it is, 0 to 1 (None while it can not tell); *message*: what it is doing now, in words ("" none).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `error_code` | text or null | no | Why it failed, as an error code; null unless it failed. |
| `finished_at` | number or null | no | When it ended, in seconds since 1970 (UTC); null while it runs. |
| `id` | text | yes | The job's id; ask for it again by this id until it is done. |
| `kind` | text | no | What the job does, such as threats.sync or agents.rescan. |
| `message` | text | no | What it is doing now, in words (at most 200 characters); empty when it says nothing. |
| `progress` | number or null | no | How far it is, from 0 to 1; null while it cannot tell. |
| `started_at` | number | no | When it started, in seconds since 1970 (UTC). |
| `state` | `running` \| `done` \| `failed` | no | Where it stands: running, done or failed. |

## KeptPrompt

A prompt the person chose to keep (``agent_activity.record_prompt_text``), as one entry of an agent instance's timeline: which instance and entry (``AgentAction.entry_id``), when, and its text (secrets removed when kept).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `at` | number | no | When the prompt was given, in seconds since 1970 (UTC). |
| `entry` | text | yes | The timeline entry's id. |
| `instance` | text | yes | The agent instance whose timeline holds the prompt. |
| `text` | text | no | The prompt's text, with secrets removed when it was kept. |

## LeaseRequest

*holder* (the app's name, at most 40 characters) shows the notifications for the next *seconds* (at most 120; renew before it runs out; 0 gives the lease up). The plugin's own notifier is silent meanwhile.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `holder` | text | yes | The name of the app that will show the notifications, at most 40 characters. |
| `seconds` | number | no | How long it will show them, at most 120 seconds; 0 gives the lease up. |

## ListSizeAcceptance

Accept a public list's new size (that waits for the person); answers every list.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `list` | text | yes | The id of the public blocklist whose new size to accept (a PublicList's id). |

## ListingAccepted

The person accepted that verified threat records the DKG node listed before are gone: how many were accepted, and how many the node still lists (those stay checked).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `accepted` | whole number | no | How many verified threat records that the threat-graph node no longer lists the person accepted as gone. |
| `still_listed` | whole number | no | How many of them the node still lists; those stay checked. |

## LocalEvent

One thing a session did, at ``at``. ``kind`` says which fields it fills: ``api`` its ``model`` and ``provider``; ``tool`` its ``tool``, ``tool_call_id``, ``result_status`` and ``duration_ms`` (0: not known); ``file`` its ``path``, ``mode`` and ``tool``; ``dependency`` its ``ecosystem``, ``package``, ``version`` and ``tool``; ``threat`` a threat met outside a tool call. ``threats`` are the threats this event met. Never the tool's command or input.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `at` | number | no | When it happened, in seconds since 1970. |
| `duration_ms` | whole number | no | Tool calls only: how long the call took, in milliseconds; 0 when not known. |
| `ecosystem` | text | no | Dependency events only: the package ecosystem, such as npm or PyPI; empty otherwise. |
| `kind` | `api` \| `tool` \| `file` \| `dependency` \| `threat` | no | What the event is: api (a model request), tool (a tool call), file, dependency (an install) or threat. |
| `mode` | text | no | File events only: how the file was touched, such as read or write; empty otherwise. |
| `model` | text | no | Model requests only: the model asked; empty otherwise. |
| `package` | text | no | Dependency events only: the package installed; empty otherwise. |
| `path` | text | no | File events only: the file the agent touched; empty otherwise. |
| `provider` | text | no | Model requests only: the model provider; empty otherwise. |
| `result_status` | text | no | Tool calls only: how the call ended, ok, error or blocked; empty while unknown. |
| `threats` | list of [LocalThreat](records.md#localthreat) | no | The threats this event met; never the tool's command or input. |
| `tool` | text | no | The agent tool that did it (tool, file, dependency and threat events); empty otherwise. |
| `tool_call_id` | text | no | Tool calls only: the agent's id for the call; empty otherwise. |
| `version` | text | no | Dependency events only: the version installed; empty when not given. |

## LocalGraph

This machine's sessions, newest first (at most the number asked for, of each kind). ``session_count`` and ``threat_count`` are the REAL totals, never a Playground test; ``sandbox`` says the Playground's tests are among the sessions (the owner's read while sandbox mode is on).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `sandbox` | true or false | no | True when the Playground's tests are among the sessions (the owner's read in sandbox mode). |
| `session_count` | whole number | no | How many real sessions the logs hold in all, never counting Playground tests. |
| `sessions` | list of [LocalSession](records.md#localsession) | no | This machine's agent sessions, newest first, at most the number asked for (up to twice that in playground mode). |
| `threat_count` | whole number | no | How many threats the real sessions met in all, never counting Playground tests. |

## LocalSession

One agent session on this machine. ``id`` is the session's own id ("unattributed" for rows that name none), ``short_id`` its last six characters ("local" for none); ``start`` / ``end`` its first and last event (0: none), ``duration_ms`` between them; ``threat_count`` / ``max_severity`` / ``tool_count`` over its events, which are in time order. ``sandbox``: the Playground's tests (served only to the owner while sandbox mode is on).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agent` | text | no | The agent that ran the session, such as hermes or claude-code. |
| `duration_ms` | whole number | no | The time between its first and last event, in milliseconds; 0 when not known. |
| `end` | number | no | When its last event happened, in seconds since 1970; 0 when it has none. |
| `ended` | true or false | no | True when the log recorded the session's end. |
| `events` | list of [LocalEvent](records.md#localevent) | no | What the session did, in time order. |
| `id` | text | no | The session's own id; unattributed for log rows that name no session. |
| `max_severity` | text | no | The highest severity among its threats; empty when it met none. |
| `model` | text | no | The last model the session asked; empty when it made no model request. |
| `sandbox` | true or false | no | True for the Playground's tests, shown only to the owner while sandbox mode is on. |
| `short_id` | text | no | The last six characters of the session's id; local when it has none. |
| `start` | number | no | When its first event happened, in seconds since 1970; 0 when it has none. |
| `status` | `active` \| `completed` \| `interrupted` \| `ended` | no | Where the session stands: active, completed, interrupted (shut down or restarted) or ended. |
| `threat_count` | whole number | no | How many threats its events met (a count). |
| `tool_count` | whole number | no | How many tool calls it made (a count). |

## LocalThreat

One threat a session met. ``identifier`` names the threat (two sessions' rows share it), ``occurrence`` this one meeting (32 hex digits; "" for a row written before occurrences existed, and for a Playground test, which the gated read does not read). ``found_in`` is where an injection was met (a closed word), ``decision`` what the hook decided (``block`` / ``flag``, "" for older rows), ``at`` when (seconds since the epoch). ``sandbox``: a Playground test, served only to the owner while sandbox mode is on.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `at` | number | no | When it was met, in seconds since 1970. |
| `category` | text | no | The threat's category, such as dependency or injection; other when the log names none. |
| `confirmed` | true or false | no | True when a verified rule found it, false for an unconfirmed (heuristic) finding. |
| `decision` | text | no | What Blackbox did: block, flag, flag (local override) or too-late (meant to stop it, but its answer came too late); empty for older rows. |
| `found_in` | text | no | Injections only: where it was met, such as in tool output; empty otherwise. |
| `identifier` | text | no | The threat's identifier; the same threat met in two sessions shares it. |
| `occurrence` | text | no | The id of this one meeting (32 hex digits) for the gated details read; empty for old rows and tests. |
| `sandbox` | true or false | no | True when this is a Playground test, shown only to the owner while sandbox mode is on. |
| `severity` | text | no | The threat's severity: info, low, medium, high or critical; info when the log names none. |
| `source` | text | no | What found it, such as public (verified graph), community, custom (a local rule), secret, llm or heuristic. |
| `title` | text | no | The threat's title as the dashboard shows it. |
| `tool` | text | no | The agent tool the threat was met in; empty when none. |

## LookupSource

Where a verified check's answer comes from right now (the dashboard's verified-sync meter): ``state`` — ``live`` (the store answers), ``loading`` (it answers, but its first download is not complete), ``partial`` (it answers, but some verified assets are not believed: checks flag, clear nothing), ``fallback`` (the store is down and the opt-in local index answers), ``paused`` (the store is down and nothing answers), ``not-live`` (no store yet) or ``unknown`` (the node is not answering); ``label`` the few words beside the mark, ``text`` the sentence.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `label` | text | no | The few words shown beside the verified-sync mark. |
| `state` | `live` \| `loading` \| `partial` \| `fallback` \| `paused` \| `not-live` \| `unknown` | no | Where verified checks get their answer: live store, loading, partial, local fallback, paused, not-live or unknown. |
| `text` | text | no | One sentence saying where verified checks get their answer right now. |

## MemoryUse

Memory in detail (bytes): all of it, what is available, used, wired, active, inactive and free (0 where this system does not say), and swap: its size, what is used and that in percent.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `active` | whole number | no | Memory recently used, in bytes; 0 where this system does not say. |
| `available` | whole number | no | Memory available to programs without swapping, in bytes. |
| `free` | whole number | no | Memory not used at all, in bytes. |
| `inactive` | whole number | no | Memory not recently used, in bytes; 0 where this system does not say. |
| `swap_percent` | number | no | Swap space in use, in percent. |
| `swap_total` | whole number | no | The size of swap space, in bytes. |
| `swap_used` | whole number | no | Swap space in use, in bytes. |
| `total` | whole number | no | All the machine's memory, in bytes. |
| `used` | whole number | no | Memory in use, in bytes. |
| `wired` | whole number | no | Memory wired in place by the system, in bytes; 0 where this system does not say. |

## NamedRule

One entry of a list no setting relaxes (always on, never allowed, not controllable, refused in every mode); ``permission``: the permission that lets an agent outside the sandbox through, when there is one.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `name` | text | yes | What the protection covers, as the person reads it. |
| `permission` | text | no | The permission that lets an agent outside the sandbox through, when there is one; empty otherwise. |
| `why` | text | no | Why no setting relaxes it, or why it can not be controlled. |

## NetworkAlert

One of the shield's alerts (SSH and login files, remote access, the system watch): its kind, when, how serious, one sentence, and a title ("" none).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `at` | number | no | When it happened, in seconds since 1970. |
| `kind` | text | yes | What kind of alert it is. |
| `severity` | `info` \| `low` \| `medium` \| `high` \| `critical` | no | How serious it is: info, low, medium, high or critical. |
| `text` | text | no | What happened, in one sentence. |
| `title` | text | no | A short title for the alert; empty when its source gives none (no source sets one today). |

## NetworkInterface

One network interface: its name, whether it is up, its speed (Mb/s, 0 unknown), whether it is the loopback, its bytes and packets in and out since boot, errors and drops, and its bytes per second now.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `bytes_in` | whole number | no | Bytes received on this interface since the machine started. |
| `bytes_out` | whole number | no | Bytes sent on this interface since the machine started. |
| `drops` | whole number | no | Packets dropped in and out on this interface since the machine started, a count. |
| `errors` | whole number | no | Receive and send errors on this interface since the machine started, a count. |
| `loopback` | true or false | no | Whether it is the loopback interface, this machine talking to itself. |
| `name` | text | yes | The interface's system name, such as en0 or lo0. |
| `packets_in` | whole number | no | Packets received on this interface since the machine started. |
| `packets_out` | whole number | no | Packets sent on this interface since the machine started. |
| `rate_in` | whole number | no | Bytes per second received since the previous reading; 0 on the first reading. |
| `rate_out` | whole number | no | Bytes per second sent since the previous reading; 0 on the first reading. |
| `speed_mbps` | whole number | no | The interface's link speed in megabits per second; 0 when unknown. |
| `up` | true or false | no | Whether the interface is up. |

## NetworkOverview

The Network Shield page's top: the protections in force, whether it blocks, whether the system protection helper is installed and an add-on is registered, the enforcer, the threat graph's state, the busiest refused names and the latest alerts. The shield's settings are ``shields.settings``'s.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `addons` | true or false | no | Whether an add-on that extends Network Shield is registered. |
| `alerts` | list of [NetworkAlert](records.md#networkalert) | no | The latest alerts, newest first. |
| `blocking` | true or false | no | Whether Network Shield blocks (true) or only watches and flags (false). |
| `enforcer` | [EnforcerStatus](records.md#enforcerstatus) | no | The system protection helper as it last reported. |
| `graph` | [GraphState](records.md#graphstate) | no | The threat graph's state as Network Shield uses it. |
| `helper` | true or false | no | Whether the system protection helper is installed. |
| `protections` | list of text | no | The protections switched on (dns, firewall, lockdown, cut, ssh-lockdown). |
| `top_blocked` | list of [BlockedName](records.md#blockedname) | no | The most often refused domain names. |

## NetworkTraffic

Which programs talk to the internet now: bytes per second in and out (internet, then loopback), each program, and how many connections reach a listed address (``threats``). ``available`` False with ``reason`` when the system can not be read (then nothing else is filled).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `apps` | list of [AppTraffic](records.md#apptraffic) | no | Each program with open connections, AI agents' programs first, then the busiest. |
| `available` | true or false | no | Whether this system's traffic could be read; when false, only reason and taken_at are filled. |
| `local_rate_in` | whole number | no | The whole machine's loopback bytes per second received, never added to the internet rates. |
| `local_rate_out` | whole number | no | The whole machine's loopback bytes per second sent, never added to the internet rates. |
| `rate_in` | whole number | no | The whole machine's internet bytes per second received, loopback left out. |
| `rate_out` | whole number | no | The whole machine's internet bytes per second sent, loopback left out. |
| `reason` | text | no | Why the traffic could not be read; "" when it could. |
| `taken_at` | number | no | When this reading was taken, in seconds since 1970. |
| `threats` | whole number | no | How many distinct remote addresses listed in the verified threat graph are connected now. |

## Notice

One notification, as Blackbox words it. ``title`` and ``body`` are lock-screen safe (which agent, what it did, Blackbox's verdict — never a path, a command, a prompt or an address); ``detail`` is the finding's own redacted title, for inside an app or when the person turned details on. ``at``: when it happened (unix seconds). ``category``: security, lifecycle, digest or watched; ``level``: info, warning or critical. ``deliver`` is false when the policy holds it back from the screen, ``held`` says why (quiet-hours, muted, rate; "" when it is shown); ``delivery`` is what the plugin's own notifier made of it (delivered, fallback, not-shown; "" when it did not take it).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agent` | text | no | The id of the agent involved, such as claude-code; "" when no agent is involved. |
| `agent_name` | text | no | The agent's name on the screen; "" when no agent is involved. |
| `at` | number | no | When it happened, in seconds since 1970. |
| `body` | text | no | The notice's lock-screen-safe text; it never holds a path, command, prompt or address. |
| `category` | text | no | The notice's category: security, lifecycle, digest or watched. |
| `deliver` | true or false | no | Whether the policy lets the notice reach the screen; false when it is held back but kept in the history. |
| `delivery` | text | no | What the engine's own notifier made of it: delivered, fallback or not-shown; "" when it did not take it. |
| `detail` | text | no | For a finding, its title and evidence joined by a dash; otherwise a shield alert's detail, an unprotected run's reason or a hooks-off problem. |
| `held` | text | no | Why it is held back: quiet-hours, muted or rate; "" when it is shown. |
| `id` | text | yes | A stable id for the thing the notice reports; a second sighting of the same thing is not added again. |
| `instance` | text | no | The key of the agent instance a click on the notice opens; "" when none. |
| `kind` | text | no | What happened in one word, such as flagged, stopped or running-as-root. |
| `level` | text | no | How serious it is: info, warning or critical. |
| `project` | text | no | The name of the project folder the agent worked in; "" when none. |
| `seq` | whole number | no | The notice's place in the feed, counting up from 1. |
| `title` | text | no | The notice's lock-screen-safe title; it never holds a path, command, prompt or address. |

## NotificationDelivery

What became of one notification: ``outcome`` delivered (the system's notification centre took it), fallback (through the system's script notifier) or not-shown; ``detail`` says it in one plain sentence.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `detail` | text | no | One plain sentence saying what became of it. |
| `outcome` | text | no | What became of it: delivered (the notification centre took it), fallback (the script notifier) or not-shown. |

## NotificationFeed

The feed after a cursor, oldest first: ``top`` is the newest notice's ``seq``, ``delivered`` the cursor up to which a deliverer showed it, ``holder`` who holds the delivery lease ("" when the plugin's own notifier delivers).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `delivered` | whole number | no | The seq up to which a deliverer has shown the feed. |
| `holder` | text | no | Who holds the delivery lease; "" when the engine's own notifier delivers. |
| `notices` | list of [Notice](records.md#notice) | no | The notices after the cursor asked for, oldest first. |
| `top` | whole number | no | The newest notice's seq; 0 when the feed is empty. |

## NotificationLease

The lease after a claim: who holds it ("" when given up), the seconds granted, when it runs out (unix seconds; none when given up) and the feed's delivered cursor, where the holder starts showing.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `delivered` | whole number | no | The feed's delivered cursor, the seq after which the holder starts showing. |
| `holder` | text | no | Who holds the lease now; "" when it was given up. |
| `seconds` | number | no | The seconds granted. |
| `until` | number or null | no | When the lease runs out, in seconds since 1970; null when it was given up. |

## NotificationPolicy

The notification policy, whole: all notices, security (on by default), an agent starting and ending, a session summary (also every ``digest_minutes`` while it runs), a new file in a watched folder, the finding's own title (``details``), quiet hours ("HH:MM-HH:MM": only critical security notices), the most a minute from each source, the agents never shown. Set by ``NotificationPolicyChange``: notices off or an agent muted waits for the person.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `details` | true or false | no | Whether notices show their detail (for a finding, its title and evidence); false keeps lock-screen-safe text only. |
| `digest` | true or false | no | Whether a one-line summary of what a session did is shown when it ends. |
| `digest_minutes` | whole number | no | Minutes between session summaries while a session runs (0 to 720); 0 means only at its end. |
| `enabled` | true or false | no | Whether Blackbox shows notifications at all; false turns every notice off. |
| `lifecycle` | true or false | no | Whether a notice is shown when an agent or sub-agent starts, ends or waits for the person. |
| `muted_agents` | list of text | no | The ids of the agents whose notices are never shown. |
| `per_minute` | whole number | no | The most notices shown in one minute from each source (1 to 60); the rest are summed into one. |
| `quiet_hours` | text | no | Quiet hours as "HH:MM-HH:MM" in local time, when only critical security notices show; "" for none. |
| `security` | true or false | no | Whether security notices are shown: refusals, flags, root use, unprotected agents and shield alerts. |
| `watched` | true or false | no | Whether a notice is shown when a new file arrives in a folder File Shield watches. |

## NotificationPolicyChange

A change of the notification policy: each field left out stays as it is. Turning ``enabled`` or ``security`` off, or muting an agent, tells the person less about threats: that waits for the person. ``muted_agents`` is the whole list of agent ids never shown; ``quiet_hours`` "HH:MM-HH:MM" (local time, "" none: only critical security notices are shown then); ``per_minute`` 1 to 60 from each source; ``digest_minutes`` 0 to 720.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `details` | true or false or null | no | Show each notice's detail (for a finding, its title and evidence) or not; null leaves it as it is. |
| `digest` | true or false or null | no | Turn session summaries on or off; null leaves it as it is. |
| `digest_minutes` | whole number or null | no | Minutes between session summaries while it runs, 0 to 720; null leaves it as it is. |
| `enabled` | true or false or null | no | Turn all notices on or off; null leaves it, and off waits for the person. |
| `lifecycle` | true or false or null | no | Turn agent start, end and waiting notices on or off; null leaves it as it is. |
| `muted_agents` | list of text or null | no | The whole list of agent ids never shown; null leaves it, and muting an agent waits for the person. |
| `per_minute` | whole number or null | no | The most notices a minute from each source, 1 to 60; null leaves it as it is. |
| `quiet_hours` | text or null | no | Quiet hours as "HH:MM-HH:MM" in local time, "" for none; null leaves them as they are. |
| `security` | true or false or null | no | Turn security notices on or off; null leaves it, and off waits for the person. |
| `watched` | true or false or null | no | Turn notices of new files in watched folders on or off; null leaves it as it is. |

## NotificationTest

One harmless notification handed to the system now: ``sent`` only when the system took it, what became of it and the notifier's state after.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `delivery` | [NotificationDelivery](records.md#notificationdelivery) | no | What became of the test notification. |
| `notifier` | [NotifierState](records.md#notifierstate) | no | The engine's own notifier's state after the test. |
| `sent` | true or false | no | Whether the system took the test notification. |

## NotifierState

The plugin's own notifier on this machine. ``kind``: app (Blackbox's notifier app), fallback (the system's script notifier) or none; ``available``: a notice reaches the screen from it; ``permission``: authorized, denied, not-determined or unknown; ``detail``: one plain sentence for the person. ``settings`` / ``settings_label``: the link that opens the system's notification settings for Blackbox and its button's words ("" when there is nothing to change there). ``can_ask``: the system has not asked the person yet and Blackbox may ask now (``allow``, from the person's click). ``screen_hidden``: the screen is shared or mirrored, so a notification waits in the notification centre.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `available` | true or false | no | Whether a notice from this notifier reaches the screen. |
| `can_ask` | true or false | no | Whether the system has not asked the person yet and Blackbox may ask now, from the person's click. |
| `detail` | text | no | One plain sentence about the notifier for the person. |
| `kind` | text | no | The engine's own notifier: app (Blackbox's notifier app), fallback (the system's script notifier) or none. |
| `permission` | text | no | The system's notification permission: authorized, denied, not-determined or unknown. |
| `screen_hidden` | true or false | no | Whether the screen is shared or mirrored, so a notification waits in the notification centre. |
| `settings` | text | no | A link that opens the system's notification settings for Blackbox; "" when there is nothing to change. |
| `settings_label` | text | no | The words for the button that opens that link; "" when there is no link. |

## OpenInSandbox

A GUI editor to relaunch inside the sandbox: ``cursor`` or ``windsurf``.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `app` | text | yes | The editor to relaunch inside the sandbox: "cursor" or "windsurf". |

## OpenPlace

A place this machine can not close to agents (Linux): accepted open, or lately not closed (``refused``: the agent was then not started).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `path` | text | yes | A place this machine can not close to agents (Linux). |
| `path_shown` | text | no | The path with any hidden characters written as their code; empty when it holds none. |
| `refused` | true or false | no | True when an agent was not started because this place could not be closed. |

## OpenPlaceChange

A place to accept open (agents may start with it although this machine could not close it), or to stop accepting; ``row`` names a stored row that can not be read.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `path` | text | no | The place to accept open, or to stop accepting. |
| `row` | text | no | Instead of path, the id of a stored row that can not be read; empty otherwise. |

## Overview

The overview. ``today_checked`` is how many agent actions Blackbox checked in the last 24 hours (a rolling window, counted exactly from the activity trail: a finding's own entry is not an action); ``enforcer`` is Network Shield's enforcer; ``items`` the health items, red ones first; ``ruleset_age`` the seconds since the threat ruleset was last synced (null when it never was).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `enforcer` | [OverviewEnforcer](records.md#overviewenforcer) | no | Network Shield's enforcer: whether it runs and what it stopped. |
| `items` | list of [OverviewHealthItem](records.md#overviewhealthitem) | no | The health items, red ones first; empty when all is well. |
| `ruleset_age` | number or null | no | Seconds since the threat ruleset was last synced; null when it never was. |
| `today_checked` | whole number | no | How many rows the activity trail holds from the last 24 hours, every row but a finding's own (session starts and prompts count). |

## OverviewEnforcer

Network Shield's enforcer (the system protection helper). ``running`` is true only while the helper is installed and its last report is fresh — measured from the report's age, never a saved flag; ``blocked_total`` is how many lookups it refused and ``firewall_dropped`` how many connections its firewall dropped, since it last started.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `blocked_total` | whole number | no | How many name lookups the helper has refused in all, a running total kept in Network Shield's state file. |
| `firewall_dropped` | whole number | no | Packets the helper's firewall rules dropped: on Linux since the helper started, on macOS since its rules last loaded; 0 when off. |
| `running` | true or false | no | True only while the system protection helper is installed and its last report is fresh. |

## OverviewHealthItem

One health item: what is wrong (``message``) and what to do about it (``what_to_do``). ``kind`` is its class: ``action`` (the person should act), ``security`` or ``info`` (nothing to do, protection unchanged); ``red`` says whether a screen may show it red — never for ``info``.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `kind` | `action` \| `security` \| `info` | no | action (the person should act), security (a protection problem) or info (nothing to do, protection unchanged). |
| `message` | text | no | What is wrong, in words for the person. |
| `red` | true or false | no | True when a screen may show the item in red; never for info. |
| `what_to_do` | text | no | What to do about it. |

## Pairing

Whether a companion app's key is paired, and where the person can confirm a held change: in the system's own dialog (``confirm_here``) or with ``blackbox approve`` in a terminal (``confirm_in_terminal``).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `confirm_here` | true or false | no | True when the person can confirm a held change in the system's own dialog. |
| `confirm_in_terminal` | true or false | no | True when the person can confirm a held change with blackbox approve in a terminal. |
| `paired` | true or false | yes | True when a companion app's key is paired with this engine. |

## PairingRequest

A companion app's key to pair (64 hex characters: 32 bytes), with ``proof``, the key in force's signature of the new key (``HMAC-SHA256(current, "pair:<new key hex>")``), when one is paired; without it a key is held for the person.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `key` | text | yes | The companion app's new key: 64 hex characters (32 bytes). |
| `proof` | text | no | The current key's HMAC-SHA256 of the new key; empty when none is paired, and the key then waits for the person. |

## Permission

One capability's setting for an agent (or every agent) and a project (or every project).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agent` | text or null | no | The agent the setting applies to; null for every agent. |
| `capability` | text | yes | The permission this setting is for. |
| `mode` | `allow` \| `ask` \| `block` | yes | What happens when an agent uses it: allow, ask the person, or block. |
| `project` | text or null | no | The project the setting applies to; null for every project. |

## PermissionCatalogue

The permissions card for one scope (``scope_words``: "every agent", or the agent and/or project it shows). ``hooks_only_note``: what applies to an agent outside the sandbox (only its hooks), as File Shield words it.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `always_blocked` | list of [NamedRule](records.md#namedrule) | no | Actions refused in every mode, each with the permission that may let an outside agent through. |
| `always_on` | list of [NamedRule](records.md#namedrule) | no | Self-protections no setting relaxes, such as changing Blackbox's own settings. |
| `folders` | list of [FolderRule](records.md#folderrule) | no | The person's folder rules: folders kept from agents. |
| `hooks_only_note` | text | no | What still applies to an agent outside the sandbox, which only its hooks reach. |
| `loosening_note` | text | no | A sentence saying loosening waits for the person's approval while tightening applies at once. |
| `never` | list of [NamedRule](records.md#namedrule) | no | What no permission unlocks, such as Blackbox's own files; empty when agents can not be sandboxed here. |
| `not_closed` | list of [OpenPlace](records.md#openplace) | no | Places this machine lately could not close at an agent's start and the person has not accepted. |
| `not_controllable` | list of [NamedRule](records.md#namedrule) | no | What the sandbox can not control on this machine, each with why. |
| `open_places` | list of [OpenPlace](records.md#openplace) | no | Places the person accepted open: agents may start although this machine could not close them. |
| `permissions` | list of [CataloguePermission](records.md#cataloguepermission) | no | Every permission, with the mode in force for this scope. |
| `restart_needed` | list of [RestartNeeded](records.md#restartneeded) | no | Running agents that still have their old permissions and must restart to get the new ones. |
| `rules` | list of [PermissionRule](records.md#permissionrule) | no | The person's permission rules for agents and projects. |
| `sandbox_unavailable` | text | no | Why agents can not be sandboxed on this machine; empty when they can. |
| `scope_agent` | text | no | The agent this view is for; empty means every agent. |
| `scope_agents` | list of [ScopeAgent](records.md#scopeagent) | no | Every agent a rule may name, and whether each runs in the sandbox. |
| `scope_project` | text | no | The project folder this view is for; empty means every project. |
| `scope_words` | text | no | The scope said in words, such as every AI agent, or an agent in a project folder. |
| `unread` | list of [UnreadRule](records.md#unreadrule) | no | Stored rows that can not be read now, so they are not in force. |

## PermissionChange

Set one capability for some agents: tightening applies at once, loosening waits for the person. ``ports`` (``local-ports`` only, 1-65535, at most 32): the localhost ports still reachable while it is blocked; a port added is a loosening.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agents` | list of text | no | The agents to set it for; empty for every agent. |
| `capability` | text | yes | The permission to set. |
| `mode` | `allow` \| `ask` \| `block` | yes | The new mode: allow, ask or block; a loosening waits for the person, a tightening applies at once. |
| `ports` | list of whole number | no | For local-ports only: up to 32 localhost ports (1-65535) still reachable while it is blocked. |
| `project` | text or null | no | The project to set it for; null for every project. |

## PermissionClear

Remove one rule — named by its words, or a stored row that can not be read by its ``row`` id. Removing a rule that blocks or asks is a loosening: it waits for the person.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agent` | text | no | The agent of the rule to remove; empty means the every-agent rule. |
| `permission` | text | no | The id of the permission whose rule to remove. |
| `project` | text | no | The project folder of the rule to remove; empty means the every-project rule. |
| `row` | text | no | Instead of the fields above, the id of a stored row that can not be read; empty otherwise. |
| `target` | text | no | The host or item of the rule to remove; empty for a rule with no target. |

## PermissionRule

One rule for an agent and/or a project ("" = every one); ``target`` and ``ports`` narrow some permissions.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agent` | text | no | The agent the rule is for; empty means every agent. |
| `mode` | `block` \| `ask` \| `allow` | yes | What the rule sets: block (refused), ask (the person answers) or allow. |
| `permission` | text | yes | The id of the permission the rule sets. |
| `ports` | list of whole number | no | The local ports still reachable while blocked, for the permission that takes ports; empty otherwise. |
| `project` | text | no | The project folder the rule is for; empty means every project. |
| `project_shown` | text | no | The project with any hidden characters written as their code; empty when it holds none. |
| `target` | text | no | The one host or item the rule is narrowed to, for permissions that take one; empty means all. |

## PostureCheck

One posture check: its id and title, its status, why, the one-click fix that would set it right ("" none), the System Settings link where the person sets it, more detail, and its weight in the score.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `detail` | text | no | More detail on what was found; empty when none. |
| `fix` | text | no | The id of a one-click fix the helper can apply (as PostureFix names it); empty when none. |
| `id` | text | yes | The check's id (for example firewall, filevault, remote-login). |
| `settings` | text | no | A link that opens the system settings page where the person changes it; empty when none. |
| `status` | `ok` \| `warn` \| `bad` \| `unknown` | no | The outcome: ok (set right), warn (partly), bad (needs fixing) or unknown (could not tell). |
| `title` | text | no | The check's name as shown to the person. |
| `weight` | whole number | no | How much the check counts towards the score. |
| `why` | text | no | Why the setting matters, in one sentence. |

## PostureFix

Ask for a one-click fix (``apply`` true: at once) or its undo (false: undoing a fix the person wanted waits for the person); the system protection helper applies it.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `apply` | true or false | no | True to apply the fix at once; false to undo it, which waits for the person's approval. |
| `fix` | text | yes | The id of the one-click fix (a PostureCheck's fix). |

## PostureFixes

The fixes the person wants now.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `wanted` | list of text | no | The ids of the one-click fixes the person wants now. |

## PostureRefreshRequested

The helper was asked for a fresh posture look (``refresh``: the request's counter).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `refresh` | whole number | no | The request counter after this ask; it goes up by one with each refresh asked for. |

## PostureView

How well this machine is set up, from the helper's latest system report: whether it is watched and checked, when, the score out of 100 (None when no check is known), each check, the fixes the person wants and those the helper applied.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `applied` | list of text | no | The ids of the fixes the helper reports it applied. |
| `checked` | true or false | no | Whether that report held the facts the posture checks need. |
| `checks` | list of [PostureCheck](records.md#posturecheck) | no | Each posture check and its outcome. |
| `score` | whole number or null | no | The weighted share of known checks that pass, 0 to 100 (a warning counts half); null when no check is known. |
| `updated_at` | number or null | no | When the helper's report was taken, in seconds since 1970; null when none. |
| `wanted` | list of text | no | The ids of the one-click fixes the person asked for. |
| `watching` | true or false | no | Whether a fresh report from the system protection helper is in hand. |

## ProgramSignature

Who signed a program: how (``apple``, ``app_store``, ``developer_id``, ``development``, ``invalid``, ``unsigned`` …), the signer and team, whether Apple notarised it, and its bundle id, app name and version.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `app_name` | text | no | The app's name; empty when not known. |
| `bundle_id` | text | no | The app's bundle id; empty when it is not an app bundle. |
| `kind` | text | yes | How the program is signed: apple, app_store, developer_id, development, invalid, unsigned and the like. |
| `notarised` | true or false | no | Whether Apple notarised the program. |
| `signer` | text | no | Who signed it, as the signing certificate names them; empty when unsigned. |
| `team` | text | no | The signer's developer team id; empty when none. |
| `version` | text | no | The app's version; empty when not known. |

## PromptTextDeleted

What deleting the kept prompt text did, and only that: how many timeline entries lost their text (``deleted``). The entries themselves stay, and so do the findings and the audit trail. The state after (how many still hold text, the recording switch) is read with ``agents.prompt_text``, never carried here.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `deleted` | whole number | no | How many timeline entries lost their kept prompt text; the entries, findings and audit trail stay. |

## PromptTextState

Whether the text of the person's prompts is kept (``agent_hooks.prompt_text.status``): ``recording`` (their switch, ``agent_activity.record_prompt_text``), ``days`` (how long history, and so kept text, is kept), ``stored`` (timeline entries that hold text now), ``since`` (when the switch last changed; 0 = never) and the state in one plain ``statement``. Never a prompt's text.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `days` | whole number | no | How many days history, and so any kept text, is kept. |
| `recording` | true or false | no | True when the person's switch to keep the text of their prompts is on. |
| `since` | number | no | When the switch last changed, in seconds since 1970 (UTC); 0 when it never did. |
| `statement` | text | no | The state in one plain sentence for the person; never a prompt's text. |
| `stored` | whole number | no | How many timeline entries hold prompt text now. |

## ProtectRequest

One file or folder, written from ``~/`` or ``/`` (never the whole disk, the home folder or a system folder).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `path` | text | yes | The file or folder to protect or stop protecting, starting with "~/" or "/". |

## ProtectedItem

One protected item as the person wrote it: a file, a folder or (built in only) a pattern; whether it exists and how many times an agent was refused it lately. ``built_in``: protected from install by the engine's own list (not removable here); ``enforced``: such an item is refused, not only flagged, in Audit mode.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `built_in` | true or false | no | True when Blackbox protects the item from install; such an item cannot be removed here. |
| `enforced` | true or false | no | True for every built-in item; built-in items are refused in Block mode and only flagged in Audit mode. |
| `exists` | true or false | no | True when the item is on disk now (always true for a built-in item). |
| `hits` | whole number | no | How many of the latest refusals were for this item (always 0 for a built-in item). |
| `item` | text | yes | The protected file, folder or pattern, written as the person or the built-in list wrote it. |
| `kind` | `file` \| `folder` \| `pattern` | yes | "file", "folder", or "pattern" (a name pattern such as "*.pem", built-in items only). |

## ProtectionChange

Stop protection (``true``: waits for the person) or turn it back on (``false``: at once).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `stopped` | true or false | yes | True to stop protection (waits for the person), false to turn it back on at once. |

## ProtectionState

Whether the person stopped Blackbox (every agent's hooks then pass everything and record nothing) and since when (``blackbox stop`` / ``start``; the dashboard's Stop).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `since` | number or null | no | When the stop was confirmed, in seconds since 1970 (UTC); null when not stopped or the time cannot be read. |
| `stopped` | true or false | no | True when the person stopped Blackbox: agents' hooks then pass everything and record nothing. |

## PublicList

One public blocklist: its id and name, how many names it holds, its ``problem`` ("" none), whether its new size is ``refused`` until the person accepts it, and the date of the copy in use.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `copy_date` | text | no | The UTC date (YYYY-MM-DD) the copy in use was downloaded; empty unless a newer download was refused. |
| `id` | text | yes | The public blocklist's id, as ListSizeAcceptance and the shield's settings name it. |
| `name` | text | no | The blocklist's name as shown to the person. |
| `names` | whole number | no | How many domain names the copy in use blocks; 0 when no copy is in use. |
| `problem` | text | no | Why the list blocks nothing (not downloaded yet, or the download failed); empty when it works. |
| `refused` | true or false | no | True after any failed download of the list while an older copy stays in use. |

## RemoteAccess

Remote access to this machine: whether the helper reports it (``watching``), whether remote access is locked (``lock``, the saved setting) and whether that lock is in force now (``lock_active``, as the helper measured it), the automatic block (its settings and whether it is in force), the addresses it blocked and the failed logins; the live sessions, the recent alerts, the failed logins per minute over the last half hour (oldest first), the remote services, and the remote-control apps and tunnels running.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `apps` | list of [RemoteTool](records.md#remotetool) | no | The remote-control apps found running. |
| `auto_block` | [AutoBlock](records.md#autoblock) | no | Whether the automatic block acts now, and why. |
| `blocked` | list of [BlockedAddress](records.md#blockedaddress) | no | The addresses blocked from logging in now. |
| `brute_force` | [BruteForce](records.md#bruteforce) | no | The automatic block's settings. |
| `failed_logins` | list of [FailedLogin](records.md#failedlogin) | no | The addresses that failed to log in lately, most failures first. |
| `failed_timeline` | list of whole number | no | Failed logins per minute over the last 30 minutes, oldest first. |
| `lock` | true or false | no | Whether remote access is set to locked (the saved setting). |
| `lock_active` | true or false | no | Whether the lock was in effect in the helper's last snapshot, however old; EnforcerStatus.remote_lock_active is the fresh reading. |
| `recent` | list of [RemoteAlert](records.md#remotealert) | no | The recent remote-access events, newest first. |
| `services` | list of [RemoteService](records.md#remoteservice) | no | The ways into this machine the system can switch on, and whether each is on. |
| `sessions` | list of [RemoteSession](records.md#remotesession) | no | The live remote sessions into this machine. |
| `tunnels` | list of [RemoteTool](records.md#remotetool) | no | The tunnels and port forwards found running. |
| `watching` | true or false | no | Whether the system protection helper reports remote access (a fresh report is in hand). |

## RemoteAlert

One recent remote-access event: its kind, when, how serious, one sentence, and the address it names ("" none).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `at` | number | no | When it happened, in seconds since 1970. |
| `kind` | text | yes | What happened (for example remote-session-new, remote-auth-failed, remote-auto-blocked). |
| `remote_ip` | text | no | The remote IP address the event names; empty when none. |
| `severity` | `info` \| `low` \| `medium` \| `high` \| `critical` | no | How serious it is: info, low, medium, high or critical. |
| `text` | text | no | What happened, in one sentence. |

## RemoteLock

What a remote write answers: the lock, the automatic block's settings and the blocked addresses.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `blocked` | list of [BlockedAddress](records.md#blockedaddress) | no | The addresses blocked from logging in now. |
| `brute_force` | [BruteForce](records.md#bruteforce) | no | The automatic block's settings. |
| `lock` | true or false | no | Whether remote access is set to locked. |

## RemoteProcess

A process running in a remote session: its process id, its name and its executable's path (never its arguments).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `name` | text | no | The process's name. |
| `path` | text | no | The path of the process's executable (never its arguments); empty when not known. |
| `pid` | whole number | yes | The process id. |

## RemoteService

One way into this machine the system can switch on (Remote Login, Screen Sharing …): its id, its name, on or off.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `id` | text | yes | The service's id (remote_login, screen_sharing, remote_management, file_sharing, remote_apple_events). |
| `label` | text | no | The service's name as shown to the person. |
| `on` | true or false | no | Whether the service is switched on. |

## RemoteSession

One remote session into this machine now: its id (what ``end_session`` names), how it came in (``how``: ssh, tailscale-ssh, screen-sharing, remote-desktop, smb, remote-apple-events) and that in words, how it logged in, the key it used, the user, the remote address and port, this machine's port, the session's process, when it started (unix seconds), how long it has run (seconds), who it is, and the processes in it.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `duration` | whole number | no | How long the session has run, in seconds. |
| `fingerprint` | text | no | The SHA256 fingerprint of the key it logged in with; empty when none. |
| `how` | text | no | How it came in: ssh, tailscale-ssh, screen-sharing, remote-desktop, smb or remote-apple-events. |
| `how_label` | text | no | How it came in, in words (for example Screen Sharing). |
| `id` | text | yes | The session's id, which SessionEnd names to end it. |
| `local_port` | whole number | no | This machine's port it connected to. |
| `method` | text | no | How it logged in: publickey, password, keyboard-interactive, or empty when not known. |
| `pid` | whole number | no | The process id of the session's process. |
| `processes` | list of [RemoteProcess](records.md#remoteprocess) | no | The processes running in the session. |
| `remote_ip` | text | no | The remote IP address. |
| `remote_port` | whole number | no | The remote port. |
| `started` | number | no | When the session started, in seconds since 1970. |
| `user` | text | no | The user it logged in as. |
| `who` | [RemoteWho](records.md#remotewho) or null | no | Who the remote address is: its IP, with its Tailscale name and host name when this machine knows them; always filled. |

## RemoteSettingsChange

Lock or unlock remote access, switch the automatic block on or off, and/or set its rules: how many failed logins (``brute_force_failures``, 3 to 50) within how many minutes (``brute_force_window_minutes``, 1 to 120) block an address for how long (``brute_force_block_minutes``, 5 to 10080). Unlocking, switching it off and any looser rule (more failures, a shorter window, a shorter block) wait for the person; the rest apply at once.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `brute_force_block_minutes` | whole number or null | no | Minutes an address stays blocked, 5 to 10080 (shorter waits for the person); null leaves it. |
| `brute_force_enabled` | true or false or null | no | True switches the automatic block on, false off (that waits for the person); null leaves it. |
| `brute_force_failures` | whole number or null | no | Failed logins that block an address, 3 to 50 (more waits for the person); null leaves it. |
| `brute_force_window_minutes` | whole number or null | no | Minutes over which failures count, 1 to 120 (shorter waits for the person); null leaves it. |
| `lock` | true or false or null | no | True locks remote access, false unlocks it (that waits for the person); null leaves it. |

## RemoteTool

A remote-control app (TeamViewer, AnyDesk …) or a tunnel (ngrok, an SSH port forward …) found running: its id and name, which it is, its processes, whether it holds a connection or listens now, and the local ports it listens on (a forward's).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `active` | true or false | no | Whether it holds a connection or listens now. |
| `id` | text | yes | The tool's id in Blackbox's catalogue of remote-control apps and tunnels, or ssh-forward-<pid> for an SSH port forward. |
| `kind` | `app` \| `tunnel` | no | What it is: app (a remote-control app) or tunnel (a tunnel or port forward). |
| `name` | text | no | The tool's name. |
| `pids` | list of whole number | no | The process ids of its running processes. |
| `ports` | list of whole number | no | The local ports it listens on (a forward's); empty when none. |

## RemoteWho

Who a remote session comes from: its address, and the names this machine knows for it (its Tailscale name, its host name; "" when none).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `host` | text | no | The host name this machine knows for that address; empty when none. |
| `ip` | text | yes | The remote IP address the session comes from. |
| `tailscale_name` | text | no | The Tailscale name this machine knows for that address; empty when none. |

## RestartNeeded

A running agent that still has its old sandbox permissions: stopping it lets it restart with the new ones. ``pid``: its process, when the agent tracker knows it (None when not).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agent` | text | no | The agent's id. |
| `instance` | text | yes | The running agent instance that still has its old sandbox permissions. |
| `name` | text | no | The agent's name as the person reads it. |
| `note` | text | no | A sentence saying that stopping the agent lets it restart with the new permissions. |
| `pid` | whole number or null | no | The agent's process id, when the agent tracker knows it; null when not. |

## SandboxAgent

One coding agent: its commands, whether it is picked for the sandbox and its launchers are in place, and how it is protected (in the sandbox, only its shells, or hooks only), with the note that says why.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `commands` | list of text | no | The commands that start the agent, which Blackbox's launchers stand in for. |
| `id` | text | yes | The agent's id, such as "claude-code". |
| `launcher` | true or false | no | True when every launcher the agent needs is in place; false for an agent not picked, except Hermes, whose launchers are checked either way. |
| `name` | text | yes | The agent's name as a person reads it. |
| `protection` | `sandboxed` \| `shells` \| `hooks` | no | How the agent runs, in the words every screen shows: sandboxed (kernel-enforced), terminal tool sandboxed with execute_code on hooks only, or hooks only. |
| `protection_note` | text | no | A sentence saying why the agent has that protection. |
| `sandboxed` | true or false | no | True when the person picked this agent to run in the sandbox. |

## SandboxApp

One GUI editor Blackbox can open inside the sandbox, and whether it is installed.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `id` | text | yes | The editor's id, such as "cursor" or "windsurf". |
| `installed` | true or false | no | True when the editor is installed on this machine. |
| `name` | text | yes | The editor's name as a person reads it. |
| `note` | text | no | What the person should know before opening the editor inside the sandbox. |

## SandboxLaunch

One way of starting an agent, and whether the sandbox's launchers reach it (``how``: the startup file, or why not).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `covered` | true or false | no | True when Blackbox's sandbox launchers come first on PATH for that way of starting. |
| `how` | text | no | The startup file that puts the launchers first, or why that way is not covered. |
| `launch` | text | yes | A way of starting an agent, in words (such as a kind of terminal window). |

## SandboxLayer

One layer of the OS sandbox (Linux has several; macOS's one is not listed apart): enforced "yes" or "no", why.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `enforced` | `yes` \| `no` | yes | "yes" when the layer is in force on this machine, "no" when it is not. |
| `layer` | text | yes | The name of the sandbox layer, such as "files" or "privileges". |
| `note` | text | no | What the layer does, or why it is not in force. |

## SandboxOpened

What File Shield says about the editor it opened.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `message` | text | no | File Shield's sentence about the editor it opened. |

## SandboxStatus

The OS sandbox: ``unavailable`` says why it can not run here ("" when it can); its layers, its profile's place, whether its launchers are first on PATH, the restart note, the agents, which ways of starting one it reaches, and the editors it can open.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agents` | list of [SandboxAgent](records.md#sandboxagent) | no | Every coding agent the sandbox knows and how each is protected. |
| `apps` | list of [SandboxApp](records.md#sandboxapp) | no | The graphical editors Blackbox can open inside the sandbox. |
| `coverage` | list of [SandboxLaunch](records.md#sandboxlaunch) | no | Each way of starting an agent and whether the sandbox's launchers reach it. |
| `layers` | list of [SandboxLayer](records.md#sandboxlayer) | no | The sandbox's layers and whether each is in force (empty on systems with a single layer, such as macOS). |
| `on_path` | true or false | no | True when a shell startup file puts Blackbox's sandbox launchers first on PATH. |
| `profile` | text | no | The path of the sandbox's profile file; empty when it has not been written. |
| `restart_note` | text | no | A reminder that an agent already running keeps its old protection until it restarts. |
| `unavailable` | text | no | Why the sandbox cannot run on this machine; empty when it can. |

## ScopeAgent

An agent a rule may name, and whether it runs in the sandbox.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `id` | text | yes | The agent's id, the name a rule uses for it. |
| `name` | text | no | The agent's name as the person reads it. |
| `sandboxed` | true or false | no | True when the agent runs inside the sandbox. |

## SessionEnd

End a live remote session (its ``RemoteSession.id``); the system protection helper ends it.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `session_id` | text | yes | The id of the live remote session to end (a RemoteSession's id). |

## SessionEndRequested

The helper was asked to end this session.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `requested` | true or false | no | Whether the system protection helper was asked to end the session. |
| `session_id` | text | no | The id of the session it was asked to end. |

## Settings

The protection settings a client may read and set (sharing consent is not one: only the person gives it, never a client).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `auto_attach` | true or false or null | no | Whether new agents are protected automatically; null when the settings could not be read yet. |
| `block_severity` | `info` \| `low` \| `medium` \| `high` \| `critical` | no | In block mode, the lowest severity that is refused: info, low, medium, high or critical. |
| `categories` | list of [CategorySetting](records.md#categorysetting) | no | Every detection category's policy, in the engine's order. |
| `category_labels` | map of text to text | no | Each detection category's name on the screen, keyed by the category's id. |
| `community_sandbox` | true or false | no | Whether community shares go to the graph's sandbox lane, which no rule reads; it shares nothing by itself. |
| `conversation_text` | `off` \| `this-dashboard` \| `on` | no | Who may read the kept conversation text now: off, this-dashboard (Blackbox's own page only) or on (any own program, 24 hours). |
| `conversation_text_until` | number or null | no | When "on" for conversation text ends, in seconds since 1970; null when it is not on. |
| `default_protected_paths` | list of text | no | The protected path patterns a reset restores; read only. |
| `discover` | true or false | no | Whether Blackbox discovers new threats; turning it off waits for the person. |
| `history_days` | whole number | no | How many days the agent history, and any kept text, is kept (1 to 365). |
| `mode` | `audit` \| `block` | yes | How Blackbox acts on a finding: audit records and flags only, block also refuses it at block_severity or above. |
| `notifications` | [NotificationPolicy](records.md#notificationpolicy) | no | The notification policy: which notices are shown, and when. |
| `osv_lookup` | true or false | no | Whether packages are checked against the open vulnerability database; off waits for the person. |
| `protected_paths` | list of text | no | The file path patterns File Access protection guards, such as ~/.ssh/*. |
| `record_prompt_text` | true or false | no | Whether the text of the person's prompts is kept, on this machine only and with secrets removed. |
| `report_min_severity` | `info` \| `low` \| `medium` \| `high` \| `critical` | no | The lowest severity a community share is made from: info, low, medium, high or critical. |
| `sharing_on` | true or false or null | no | Whether community sharing is on now (switch and the person's consent); null when it could not be told. Read only. |

## SettingsChange

The settings to change; a field left out stays as it is. Lowering protection waits for the person.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `auto_attach` | true or false or null | no | Protect new agents automatically; null leaves it, and turning it off waits for the person. |
| `block_severity` | text or null | no | The new lowest severity refused in block mode (info to critical); null leaves it as it is. |
| `categories` | list of [CategoryChange](records.md#categorychange) | no | The detection categories to change; an empty list leaves them all as they are. |
| `community_sandbox` | true or false or null | no | Send community shares to the graph's sandbox lane or not; null leaves it as it is. |
| `conversation_text` | text or null | no | Who may read the kept conversation text: off, this-dashboard or on (24 hours); each step up waits for the person. |
| `discover` | true or false or null | no | Discover new threats or not; null leaves it, and turning it off waits for the person. |
| `history_days` | whole number or null | no | How many days the history is kept (1 to 365); null leaves it as it is. |
| `mode` | text or null | no | The new mode, audit or block; null leaves it, and a change that lowers protection waits for the person. |
| `notifications` | [NotificationPolicyChange](records.md#notificationpolicychange) or null | no | A change of the notification policy; fields it leaves out stay as they are. |
| `osv_lookup` | true or false or null | no | Check packages against the vulnerability database or not; turning it off waits for the person. |
| `protected_paths` | list of text or null | no | The whole new list of protected path patterns (at most 100); removing any entry waits for the person. |
| `record_prompt_text` | true or false or null | no | Keep the text of the person's prompts; turning it on waits for the person, off applies at once. |
| `report_min_severity` | text or null | no | The new lowest severity a community share is made from (info to critical); null leaves it. |

## ShieldAddition

What an installed add-on serves on a shield: ``shield`` and ``name`` say which, ``provider`` is the add-on's package, ``data`` its record as JSON (the listing's ``schema`` describes it).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `data` | object | yes | The add-on's own record as JSON; the listing's schema describes it. |
| `name` | text | yes | The addition's name on that shield. |
| `provider` | text | yes | The package name of the add-on that serves it. |
| `shield` | text | yes | The shield the addition is served on. |

## ShieldAdditionInfo

One addition a shield serves: ``method`` GET (it only reads) or POST (it changes); ``params``, the query names a GET reads; ``schema``, the JSON Schema of its ``data``; ``judged``, a POST that may wait for the person (428).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `judged` | true or false | no | True for a POST that may wait for the person's confirmation (answered with HTTP 428). |
| `method` | text | yes | GET when it only reads, POST when it changes something. |
| `name` | text | yes | The addition's name on the shield. |
| `params` | list of text | yes | The query parameter names a GET addition reads; empty when it reads none. |
| `provider` | text | yes | The package name of the add-on that serves it. |
| `schema` | object | yes | The JSON Schema of the data the addition answers. |

## ShieldEvent

One event of a shield's local report (the shields screen's events): what happened, what to do, its facts and the session's steps. ``story`` is HTML-safe text with a few bold spans. A LIST never serves the person's request: ``asked`` is always "", and ``story`` is "" for an event whose story would hold the request (Trader Shield's, until its prose is built without it). ``event_id``: the event's one id (``shields.event_id``: derived from the event, never its place); the one-event read takes it. ``sandbox``: a Playground test, read from the sandbox's own logs (the old page's ``"sandbox": true``, its SANDBOX tag) — only to the owner while sandbox mode is on (the list, and the one-event read by the id the list gave); never a real event.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `asked` | text | no | Always empty in a list; the single-event read gives the person's latest request before the action. |
| `at` | number | yes | When the event happened, in seconds since 1970. |
| `command` | text | no | The agent's command or action, with secrets removed; empty when the event has none. |
| `event_id` | text | no | The event's stable id (16 hex digits); pass it to the single-event read. |
| `facts` | list of [ShieldEventFact](records.md#shieldeventfact) | no | The event's labelled facts, in the order they are shown. |
| `identifier` | text | yes | The identifier of the rule or finding behind the event, such as "files:file-hit". |
| `logo` | text | no | A logo's path on this engine (such as a wallet's logo); empty when none. |
| `outcome` | text | no | What Blackbox did: "blocked" (stopped it), "flagged" (let it run and marked it) or "seen" (only noticed). |
| `sandbox` | true or false | no | True for a Playground test read from the sandbox's own logs, never a real event. |
| `session` | [ShieldEventSession](records.md#shieldeventsession) | no | The agent session the event happened in; its fields are empty when there is none. |
| `severity` | text | no | How serious the event is: "info", "low", "medium", "high" or "critical". |
| `story` | text | no | What happened, in sentences of HTML-safe text with a few bold spans; empty in a list when it would hold the request. |
| `timeline` | list of [ShieldEventStep](records.md#shieldeventstep) | no | The steps of the agent session around the event. |
| `title` | text | no | A one-line title of what happened. |
| `tool` | text | no | The tool or channel the action went through; empty when none. |
| `what_to_do` | list of text | no | What the person can do about the event, one sentence each, in the order the shield wrote them; empty when nothing. |

## ShieldEventFact

One labelled fact of a shield event; ``mono``: shown in a fixed-width font.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `label` | text | yes | The fact's name, such as "Path" or "Agent". |
| `mono` | true or false | no | True when the value should be shown in a fixed-width font (a path, a command, an address). |
| `value` | text | no | The fact's value. |

## ShieldEventSession

The agent session a shield event happened in.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `agent` | text | no | The agent the session belongs to. |
| `end` | text | no | When the session's latest step happened, as text of seconds since 1970; empty when not known. |
| `id` | text | no | A short id of the agent session; empty when the event has no session. |
| `model` | text | no | The AI model the session used; empty when not known. |
| `start` | text | no | When the session's first step happened, as text of seconds since 1970; empty when not known. |
| `status` | text | no | How the session stands: "active", "completed", "interrupted" or "ended"; empty when not known. |
| `steps` | whole number | no | How many steps the session holds. |

## ShieldEventStep

One step of the session around a shield event (a model call, a tool call, a file read …): the agent's own action, never the person's words; ``this``: the step the event is about.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `at` | number | no | When the step happened, in seconds since 1970. |
| `label` | text | no | A short line saying what the agent did in this step. |
| `result` | text | no | How the tool call ended: "ok", "error" or "blocked"; empty when not known. |
| `this` | true or false | no | True for the step the event is about. |
| `threat_titles` | list of text | no | The titles of the threats found in this step, at most four. |
| `threats` | list of text | no | What Blackbox did about threats found in this step: "blocked" and/or "flagged". |
| `tool` | text | no | The tool the agent used in this step; empty when none. |
| `type` | text | yes | What kind of step it was: "api" (a model call), "tool", "file", "dependency" or "threat". |

## ShieldOption

One of a shield's chosen options and its values (a personal option — the person's own wallet addresses — never).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `name` | text | yes | The option's name in the shield's settings. |
| `values` | list of text | no | The values chosen for the option; personal options (such as wallet addresses) are never listed. |

## ShieldRow

One row of a shield's card: an icon and a state (``ok``, ``warn``, ``off`` …), its words, a second line, a logo (a path on this engine, "" when none).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `icon` | text | no | The row's icon: a short symbol or icon name such as "file" or "folder". |
| `logo` | text | no | A logo's path on this engine (for example a wallet's logo); empty when the row has none. |
| `state` | text | no | How the row stands, as a short word such as "ok", "on", "watch", "warn", "none" or "off". |
| `sub` | text | no | A smaller second line under the row's words; empty when there is none. |
| `text` | text | no | The row's main words. |

## ShieldSection

A titled group of rows on a shield's card ("Found on this machine", "Always watching").

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `help` | text | no | A sentence explaining what the section shows. |
| `rows` | list of [ShieldRow](records.md#shieldrow) | no | The section's rows, in the order the card shows them. |
| `title` | text | no | The section's heading, such as "Found on this machine". |

## ShieldSettingField

One field of a shield's form. *kind*: ``toggle`` (the engage switch, ``ShieldSettingsForm.enabled``), ``multi-pick`` (ids from *options*) or ``lines`` (text typed one per line; each must match *pattern* in full when it has one — the shield still decides). *guards_key_places*: each picked option guards that choice's own key places (a wallet's).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `guards_key_places` | true or false | no | Whether each picked choice also guards that choice's own key places, such as a wallet's files. |
| `help` | text | no | The field's help text on the screen. |
| `key` | text | yes | The field's key, which its saved values are named by. |
| `kind` | `toggle` \| `multi-pick` \| `lines` | yes | The field's kind: toggle (the on/off switch), multi-pick (ids from options) or lines (text, one entry per line). |
| `label` | text | no | The field's label on the screen. |
| `options` | list of [ShieldSettingOption](records.md#shieldsettingoption) | no | The choices of a multi-pick field; empty for other kinds. |
| `pattern` | text | no | A regular expression each line of a lines field must match in full; "" when there is none. |

## ShieldSettingOption

One choice of a multi-pick field: its id, its name, its ``status`` (``supported`` or why it is not, such as ``needs-helper``), a ``logo`` path on this engine ("" none) and ``note``, the sentence that says why when it is not plainly supported.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `id` | text | yes | The choice's id, the value a multi-pick field stores. |
| `logo` | text | no | A path to the choice's logo on this engine; "" when it has none. |
| `name` | text | no | The choice's name on the screen. |
| `note` | text | no | A sentence saying why the choice is not plainly supported; "" when it is. |
| `status` | text | no | Whether the choice works here: supported, or a word saying why not, such as needs-helper. |

## ShieldSettingUnread

A stored entry the shield keeps out of force (it can not be read, or it is past the list's limit): its option, its text as stored (what a removal names), how Settings shows it, and why.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `option` | text | yes | The key of the field the stored entry belongs to. |
| `shown` | text | no | How the entry is shown on the screen. |
| `text` | text | no | The entry's text as stored, the text a removal names. |
| `why` | text | no | Why the entry is not in force: it can not be read, or it is past the list's limit. |

## ShieldSettingValues

One option's values: a multi-pick field's chosen ids, or a lines field's lines (by the field's *key*).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `key` | text | yes | The key of the field these values belong to. |
| `values` | list of text | no | The field's values: a multi-pick field's chosen ids, or a lines field's lines. |

## ShieldSettingsChange

Switch the shield on or off (*enabled*), replace the *values* of some of its fields, and/or remove stored entries not in force (*remove_unreadable*, by their option and text). Anything not named is kept. Switching it off, picking less, allowing more or listing fewer protected entries waits for the person.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `enabled` | true or false or null | no | Switch the shield on or off; null leaves it, and switching it off waits for the person. |
| `remove_unreadable` | list of [ShieldSettingValues](records.md#shieldsettingvalues) | no | Stored entries not in force to remove, each by its field key and its stored text. |
| `values` | list of [ShieldSettingValues](records.md#shieldsettingvalues) | no | Fields whose values to replace, each whole; fields not named are kept, and weakening ones wait for the person. |

## ShieldSettingsForm

One shield's settings as Settings draws them: its *fields* in order, whether it is *enabled*, the saved *values* of its other fields, the *problems* of the saved settings and the stored entries not in force.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `enabled` | true or false | no | Whether the shield is switched on. |
| `fields` | list of [ShieldSettingField](records.md#shieldsettingfield) | no | The form's fields in order, the on/off switch first. |
| `id` | text | yes | The shield's id. |
| `problems` | list of text | no | Sentences saying what is wrong with the saved settings; empty when nothing is. |
| `unreadable` | list of [ShieldSettingUnread](records.md#shieldsettingunread) | no | Stored entries the shield keeps out of force. |
| `values` | list of [ShieldSettingValues](records.md#shieldsettingvalues) | no | The saved values of the form's fields other than the on/off switch. |

## ShieldStatus

One shield: whether it is on, and whether Blackbox stops what it finds (block) or records it — and the card the person sees: its tagline, whether it is in beta, the identifier patterns of the findings it claims (its mark on a finding), its chosen options, what is wrong with its settings, and its card's sections.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `beta` | true or false | no | True when the shield is still in beta. |
| `blocking` | true or false | no | True when Blackbox is in block mode and stops what it finds; false when it only records and flags. |
| `claims` | list of text | no | The finding identifier patterns this shield claims as its own (for example "*:crypto-wallet"). |
| `enabled` | true or false | no | True when the shield is switched on. |
| `id` | text | yes | The shield's id, such as "trader", "file-shield" or "network-shield". |
| `name` | text | no | The shield's name as a person reads it. |
| `options` | list of [ShieldOption](records.md#shieldoption) | no | The shield's chosen options and their values, sorted by name. |
| `page` | text | no | The shield's own page on the dashboard, such as "/shields/file-shield"; empty when none. |
| `problems` | list of text | no | What is wrong with the shield's stored settings, one sentence each; empty when nothing is. |
| `sections` | list of [ShieldSection](records.md#shieldsection) | no | The groups of rows the shield's card shows. |
| `tagline` | text | no | One line saying what the shield protects. |

## SshAccessStatus

SSH access as Network Shield sees it. *enabled*: the helper reports SSH control in effect now; *sessions*: live sessions into this machine; *keys_waiting*: keys that can log in and are not approved. The Network Shield page's whole view: the stored and effective level and every level there is, the organisation that manages it, why the level would lock everyone out (``refused``, "" when it would not), the helper's control, the keys that can log in (``keys_complete`` False with ``keys_reason`` when they could not all be read), the fingerprints the person approved here (``own_approvals``), stored approvals not in force, the sessions now, recent events and the freeze.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `approved` | list of [SshApproval](records.md#sshapproval) | no | The approvals in force, the person's own and the organisation's. |
| `control` | [SshControl](records.md#sshcontrol) | no | Whether the system protection helper enforces SSH access here, as it last reported. |
| `effective_level` | text | no | The SSH access level in force now; an organisation's level wins over a lower one the person chose. |
| `enabled` | true or false | no | True when the system protection helper has reported on SSH access in the last few minutes. |
| `freeze` | [FreezeStatus](records.md#freezestatus) or null | no | Whether this machine is frozen; null when the freeze state was not given. |
| `keys` | list of [SshKey](records.md#sshkey) | no | Every key that can log in to this machine. |
| `keys_complete` | true or false | no | False when some authorized-keys files could not be read, so the key list may be incomplete. |
| `keys_read_at` | number or null | no | When the keys were last read, in seconds since 1970; null when they have not been read. |
| `keys_reason` | text | no | Why the key list is incomplete; empty when it is complete. |
| `keys_waiting` | whole number | no | How many keys that can log in here are not approved. |
| `level` | text | no | The SSH access level the person chose: "flag", "strict" or "maximum". |
| `levels` | list of text | no | Every SSH access level there is, lowest first. |
| `logins` | list of [SshLogin](records.md#sshlogin) | no | The SSH sessions open now, into and out of this machine. |
| `organisation` | [SshOrganisation](records.md#sshorganisation) or null | no | The organisation that manages this machine's SSH access; null when none does. |
| `own_approvals` | list of text | no | The SHA256 fingerprints the person approved on this machine. |
| `recent` | list of [SshNote](records.md#sshnote) | no | The latest SSH access events, newest first. |
| `refused` | text | no | Why the level would lock everyone out, so it is not applied; empty when it would not. |
| `sessions` | whole number | no | How many live SSH sessions come into this machine now. |
| `unreadable` | list of [SshUnreadable](records.md#sshunreadable) | no | Stored approvals that are not in force because they cannot be read. |

## SshApproval

One approval in force: the SHA256 fingerprint it lets in, whether it is a ``key`` or a certificate ``authority``, the users it may log in as (none: any), its label, and who gave it (``origin``: ``local``, the person here, or ``organisation``, which the person can not remove). Never the key's public text.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `fingerprint` | text | yes | The SHA256 fingerprint of the key or certificate authority this approval lets in. |
| `kind` | `key` \| `authority` | no | "key" for a single approved key, "authority" for an approved certificate authority. |
| `label` | text | no | A short name for the approval, such as the key's comment. |
| `origin` | `local` \| `organisation` | no | Who gave the approval: "local" is the person here, "organisation" is the managing organisation (not removable here). |
| `users` | list of text | no | The accounts it may log in as; empty means any account it is already allowed into. |

## SshControl

Whether the system protection helper enforces SSH access here: ``supported`` on this system, its ``error`` ("" none), whether the setting is ``in_effect`` (None until the helper says), and ``fresh``: the helper reported lately.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `error` | text | no | Why SSH control is not in force or was refused; empty when there is no error. |
| `fresh` | true or false | no | True when the system protection helper has reported in the last few minutes. |
| `in_effect` | true or false or null | no | True or false as the helper last measured whether its SSH setting is in force; null when not known. |
| `supported` | true or false | no | True when the system protection helper can control SSH access on this system. |

## SshKey

One key that can log in to this machine: whose authorized-keys file it is in (``file``: that file's path, for the owner's screens), its comment and type, its SHA256 fingerprint, whether it is approved, and whether it is a certificate authority (approved by its public key). Never the key's public text.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `approved` | true or false | no | True when an approval in force lets this key in for this account. |
| `cert_authority` | true or false | no | True when the line marks a certificate authority rather than a single key. |
| `comment` | text | no | The comment written after the key in its file, shortened when long. |
| `file` | text | no | The path of the authorized-keys file the key is in. |
| `fingerprint` | text | yes | The key's SHA256 fingerprint, as "SHA256:<base64>"; the key's public text is never given. |
| `key_type` | text | no | The key's type, such as "ssh-ed25519". |
| `user` | text | yes | The account whose authorized-keys file holds this key. |

## SshKeyApproval

Approve the key with this fingerprint for these users, with a label the person gives it (that waits for the person; "" lets the shield label it with the key's comment).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `fingerprint` | text | yes | The SHA256 fingerprint of the key to approve. |
| `label` | text | no | A label for the key; empty labels it with the key's own comment. |
| `users` | list of text | no | The user names the key is approved for. |

## SshKeyChoice

One key, by its SHA256 fingerprint (an unapproval applies at once).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `fingerprint` | text | yes | The SHA256 fingerprint of the key. |

## SshKeyRemoval

Remove this key from this user's authorized-keys file (the helper does it).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `fingerprint` | text | yes | The SHA256 fingerprint of the key to remove. |
| `user` | text | yes | The user whose authorized-keys file the key is removed from. |

## SshKeyRemovalRequested

A removal was handed to the system protection helper (read SSH access again to see it gone).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `requested` | true or false | no | Whether the removal was handed to the system protection helper (read SSH access again to see it gone). |

## SshLogin

One SSH session now: ``in`` to this machine or ``out`` from it, the remote address and port, this machine's port, the user, the program and its process (``pid``), when it started (unix seconds), how it logged in, the key it used (its SHA256 fingerprint, "" when none or not known), and whether that key is approved (None when it can not be told).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `approved` | true or false or null | no | True or false: whether the key used is approved; null when it cannot be told (no key, or outgoing). |
| `direction` | text | no | "in" for a session into this machine, "out" for one this machine opened to another. |
| `fingerprint` | text | no | The SHA256 fingerprint of the key or certificate authority used; empty when none or not known. |
| `local_port` | whole number | no | This machine's port number. |
| `method` | text | no | How the session logged in, such as "publickey" or "password"; empty for an outgoing session. |
| `pid` | whole number | no | The process id of the session on this machine. |
| `program` | text | no | How the session runs: ssh for one coming in, the SSH client's name for one going out, or tailscale-ssh. |
| `remote_ip` | text | no | The other machine's IP address. |
| `remote_port` | whole number | no | The other machine's port number. |
| `started` | number | no | When the session started, in seconds since 1970; for an outgoing session, the time it was read, which changes on each read. |
| `user` | text | no | The account logged in to on this machine; empty for an outgoing session. |

## SshNote

One recent SSH access event: when, what (one line), and its kind.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `at` | number | yes | When the event happened, in seconds since 1970. |
| `kind` | text | no | The kind of event, such as "ssh_unapproved_session", "ssh_unapproved_key" or "freeze_started". |
| `text` | text | no | One sentence saying what happened. |

## SshOrganisation

The organisation that manages this machine's SSH access, the level it sets (None: it sets none), and whether it lets the person add approvals of their own (``local_entries_allowed``).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `level` | text or null | no | The lowest SSH access level the organisation allows ("flag", "strict" or "maximum"); null when it sets none. |
| `local_entries_allowed` | true or false | no | True when the organisation lets the person add their own approvals here. |
| `name` | text | yes | The name of the organisation that manages this machine's SSH access. |

## SshSettingsChange

Set SSH access's ``level`` (lowering it waits for the person) and/or remove stored approvals that are not in force, by their ``text`` (at once).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `level` | text or null | no | The SSH access level to set: flag, strict or maximum; null leaves it (lowering it waits for the person). |
| `remove_unreadable` | list of text | no | The texts of stored approvals that are not in force, to remove at once; empty removes none. |

## SshUnreadable

One stored approval that is not in force (it can not be read): how it is shown, why, and its stored ``text`` — what a removal names.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `shown` | text | yes | The stored approval as a person should see it, with hidden characters made visible and long text shortened. |
| `text` | text | no | The stored approval exactly as saved; send this text back to remove it. |
| `why` | text | no | Why the approval is not in force (it could not be read, or the list is over its limit). |

## StartupItem

Something that starts by itself (a launch agent or daemon, a login item, a profile, a kernel extension …): its kind and that in words, its id and label, the program it runs, how risky and why, who signed it, when it was added (None: not known), whether it is Blackbox's own, and whether it claims to be without being it.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `added_at` | number or null | no | When Blackbox first saw the item, in seconds since 1970; null when not known. |
| `claims_own` | true or false | no | True when it looks like one of Blackbox's own startup items but Blackbox cannot prove it is. |
| `id` | text | no | The item's identifier as the system reports it. |
| `kind` | text | no | What kind of item it is (launch-agent, launch-daemon, login-item, profile, kernel-extension, systemd-unit …). |
| `kind_name` | text | no | The kind in words, as shown to the person. |
| `label` | text | no | The item's label; when the system gives none, its program's file name or Unnamed item, so it is never empty. |
| `own` | true or false | no | Whether it is one of Blackbox's own startup items. |
| `program` | text | no | The program it runs; empty when it names none. |
| `risk` | `critical` \| `high` \| `medium` \| `checking` \| `low` | no | How risky it is: critical, high, medium or low; checking while its signature is still being read. |
| `signature` | [ProgramSignature](records.md#programsignature) or null | no | Who signed the program it runs; null when not read or none. |
| `why` | text | no | Why it has that risk, in one sentence. |

## SystemStatus

The machine now: CPU use (percent; per core, the load averages, logical and physical cores), memory use (percent, and in detail), its disks, the disks' read and write bytes per second, the network interfaces, how many processes run, the battery (None without one), and how long it has been up (seconds).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `battery` | [Battery](records.md#battery) or null | no | The battery; null when the machine has none. |
| `cpu_cores` | list of number | no | Each logical core's use since the previous reading, in percent. |
| `cpu_load` | list of number | no | The system load averages over 1, 5 and 15 minutes; empty when the system does not give them. |
| `cpu_logical` | whole number | no | How many logical CPU cores the machine has. |
| `cpu_percent` | number | no | Total CPU use since the previous reading, in percent; 0 on a fresh engine's first reading. |
| `cpu_physical` | whole number | no | How many physical CPU cores the machine has; 0 when unknown. |
| `disk_read_rate` | whole number | no | Bytes per second read from disk since the previous reading. |
| `disk_write_rate` | whole number | no | Bytes per second written to disk since the previous reading. |
| `disks` | list of [DiskUse](records.md#diskuse) | no | The mounted disks shown: the system volume and, where there is one, the data volume. |
| `interfaces` | list of [NetworkInterface](records.md#networkinterface) | no | The network interfaces that are up or have carried traffic, busiest first and loopback last. |
| `memory` | [MemoryUse](records.md#memoryuse) | no | Memory and swap use in detail. |
| `memory_percent` | number | no | Memory in use, in percent. |
| `processes` | whole number | no | How many processes are running. |
| `taken_at` | number | no | When this reading was taken, in seconds since 1970. |
| `uptime_seconds` | number | no | How long the machine has been up, in seconds. |

## TamperGuardChange

Switch the tamper guard on (at once) or off (while it is on, that waits for the person).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `on` | true or false | yes | True switches the tamper guard on at once; false switches it off, which waits for the person while it is on. |

## TamperGuardState

Whether the tamper guard is on.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `on` | true or false | no | Whether the tamper guard is on. |

## TamperStatus

The tamper look: whether it was checked; with DNS Shield on, whether the system still asks Blackbox's resolver (``dns_ok``; None unchecked); the DNS servers in use, proxies set, VPNs up, the firewall's state, and whether the tamper guard is on (None unchecked).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `checked` | true or false | no | Whether the helper has reported the network settings; when false the other fields are empty. |
| `dns_ok` | true or false or null | no | With DNS Shield on, whether the system still asks Blackbox's resolver first; null when not checked. |
| `dns_servers` | list of text | no | The DNS servers the system uses, in order. |
| `dns_shield` | true or false or null | no | Whether DNS Shield is in effect now; null when not checked. |
| `firewall` | text | no | The system firewall's state: on, off, block-all or unknown. |
| `guard` | true or false or null | no | Whether the tamper guard, which puts these settings back when changed, is on; null when not checked. |
| `proxy` | list of text | no | The kinds of proxy set: http, https, socks, auto-config or auto-discovery; empty when none. |
| `vpn_count` | whole number | no | How many VPN connections are up. |

## ThreatMatch

What the threat graph says about one value (a domain, an address, a package).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `category` | text or null | no | The matching rule's category, such as dependency or ioc; null when not found. |
| `found` | true or false | no | True when the threat graph lists the value. |
| `severity` | text or null | no | The matching rule's severity, such as low, medium, high or critical; null when not found. |
| `tier` | text or null | no | Which tier lists it: verified or community; null when the value was not found. |
| `title` | text or null | no | The matching rule's title or name; null when not found. |
| `value` | text | yes | The value that was looked up (a domain, an address, a package and so on). |

## ThreatRule

One rule of the threat graph, by its ``identifier``: a ``verified`` rule, or a ``community`` one when only the community tier lists it. ``name`` and ``severity`` are the graph's; ``advisory_id`` an advisory it names. ``community`` is what the community tier says of the same identifier (None when it does not list it). ``category`` is the identifier's kind of rule (dependency, injection, escalation, fileaccess, skill, secret, ioc, other); ``kind`` what the graph calls the threat (malware, phishing, vulnerability, …). A package rule names its ``ecosystem``, ``package``, ``version`` and ``fixed_version``; an injection its ``owasp`` category; an escalation its ``tool`` and ``arg_shape``; a file access its ``tool`` and ``file_category``; an indicator its ``ioc_type`` and the feed it came from (``source_id``); a skill its ``skill``, ``skill_version`` and ``danger_shape``. ``references`` are advisories and links (text: a client checks a link before it opens one), ``sources`` the graph's sources, ``modified`` when the graph last changed the rule. A field the graph does not fill is "".

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `advisory_id` | text | no | The id of an advisory the rule names; empty when it names none. |
| `arg_shape` | text | no | Escalation rules: the shape of the tool arguments that make the call dangerous; empty otherwise. |
| `category` | text | no | The rule's kind, from its identifier: dependency, injection, escalation, fileaccess, skill, secret, ioc or other. |
| `community` | [CommunityStanding](records.md#communitystanding) or null | no | What the community tier says of the same identifier; null when the community does not list it. |
| `contributor` | text | no | Who the graph credits as the rule's contributor; empty when it names none. |
| `danger_shape` | text | no | Skill rules: what makes the skill dangerous; empty otherwise. |
| `description` | text | no | The graph's description of the threat; empty when not given. |
| `ecosystem` | text | no | Package rules: the package ecosystem, such as npm or PyPI; empty otherwise. |
| `file_category` | text | no | File-access rules: the kind of file the rule protects; empty otherwise. |
| `fixed_version` | text | no | Package rules: the first version with the fix; empty when none is known. |
| `identifier` | text | yes | The rule's identifier, the key it was looked up by. |
| `ioc_type` | text | no | Indicator rules: the indicator's type, such as a domain, an address or a URL; empty otherwise. |
| `kind` | text | no | What the graph calls the threat, such as malware, phishing or vulnerability; empty when not given. |
| `modified` | text | no | When the graph last changed the rule, as the graph's dateModified text; empty when not given. |
| `name` | text | no | The rule's name as the graph gives it; empty when not given. |
| `owasp` | text | no | Injection rules: the OWASP category it falls under; empty otherwise. |
| `package` | text | no | Package rules: the package's name; empty otherwise. |
| `references` | list of text | no | Advisories and links about the threat, as text; check a link before opening it. |
| `severity` | text | no | The rule's severity as the graph gives it, such as low, medium, high or critical; empty when not given. |
| `skill` | text | no | Skill rules: the agent skill's name; empty otherwise. |
| `skill_version` | text | no | Skill rules: the affected skill version; empty otherwise. |
| `source_id` | text | no | Indicator rules: the feed the indicator came from; empty otherwise. |
| `sources` | list of text | no | The sources the graph names for the rule. |
| `tier` | `verified` \| `community` | no | Which tier the rule comes from: verified, or community when only the community lists it. |
| `tool` | text | no | Escalation and file-access rules: the agent tool the rule watches; empty otherwise. |
| `version` | text | no | Package rules: the affected version; empty otherwise. |

## ThreatStatus

The local copy of the threat graph: how current it is and how many rules it holds. The owner also reads the verified-sync meter (null for anyone else: it says what this machine holds): assets the node downloaded (``downloaded_assets``, with ``downloaded_triples``), turned into rules (``compiled_assets``), the graph's size (``graph_assets``: None while the node has not said it), ``percent_downloaded``, the sync's step as a sentence (``phase_text``, "" when there is nothing to say) and where verified answers come from (``lookups``), each tier's progress (``sync_progress``) and ``community_version`` (it moves when the community tier changes: a page reloads its community view on it). A number nobody could read is None, never 0.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `community_rules` | whole number | no | How many community-graph rules this machine holds (a count). |
| `community_version` | text or null | no | Owner only: a version tag that changes whenever the community tier changes; null when unread. |
| `compiled_assets` | whole number or null | no | Owner only: how many downloaded assets were turned into rules; null when it could not be read. |
| `downloaded_assets` | whole number or null | no | Owner only: how many graph assets the local node has downloaded; null when it could not be read. |
| `downloaded_triples` | whole number or null | no | Owner only: how many graph statements (triples) the local node has downloaded; null when unread. |
| `graph_assets` | whole number or null | no | Owner only: how many assets the verified graph holds in all; null while the node has not said. |
| `last_sync` | number or null | no | When the last finished sync ended, in seconds since 1970; null when no sync has finished. |
| `lookups` | [LookupSource](records.md#lookupsource) or null | no | Owner only: where verified checks get their answer right now; null when it could not be read. |
| `percent_downloaded` | number or null | no | Owner only: how much of the graph is downloaded, as a percentage from 0 to 100; null when unread. |
| `phase_text` | text or null | no | Owner only: the sync's current step as a sentence; empty when there is nothing to say, null when unread. |
| `state` | `synced` \| `syncing` \| `behind` \| `unavailable` \| `unknown` | yes | How current the local threat graph is: synced (last sync finished), syncing, behind, unavailable or unknown. |
| `sync_progress` | [GraphSyncProgress](records.md#graphsyncprogress) or null | no | Owner only: each graph tier's sync progress; null when it could not be read. |
| `verified_rules` | whole number | no | How many verified-graph rules this machine holds (a count). |

## TierProgress

One tier's sync progress: how many rules it holds (``count``), its ``state`` (Blackbox's word, such as ``ready``, ``syncing``, ``empty``, ``unreachable``, ``not-subscribed``, ``paused``) and the ``label`` a page shows for it.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `count` | whole number | no | How many rules this tier of the threat graph holds on this machine right now. |
| `label` | text | no | The few words a page shows for this tier's progress. |
| `state` | text | no | Where the tier's sync stands: verified tier ready, syncing, incomplete, empty, unreachable or not-subscribed; community tier ready, paused or not-configured. |

## Unfreeze

Lift this machine's freeze: ``local`` (the person's own yes), ``code`` with the organisation's ``release_code``, or ``organisation`` with its signed release (``signature_hex``, an ed25519 signature, and the ``command_id``, ``expires_at`` and ``machine_id`` it is bound to). Lifting a freeze in force waits for the person; the held approval never keeps the release code.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `by` | `local` \| `code` \| `organisation` | no | How the freeze is lifted: local (the person's yes), code (the organisation's release code) or organisation (its signed release). |
| `command_id` | text | no | The id of the organisation's release command the signature is bound to. |
| `expires_at` | whole number | no | When the signed release stops being valid, in seconds since 1970. |
| `machine_id` | text | no | The id of the machine the signed release is bound to. |
| `release_code` | text | no | The organisation's release code, when by is code; never kept in the held approval. |
| `signature_hex` | text | no | The organisation's ed25519 signature of the release, in hex, when by is organisation. |

## UnreadRule

A stored row that can not be read now, so it is not in force; ``id`` takes it out (``list`` says which).

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `id` | text | yes | The stored row's id; pass it as row to a clear to take the row out. |
| `list` | `permissions` \| `folders` \| `open_places` | yes | Which stored list the row is in: permissions, folders or open_places. |
| `text` | text | no | The stored row as the person reads it. |
| `why` | text | no | What keeps the row from being read, so it is not in force. |

## Verdict

Blackbox's judgement of one action. ``checked`` is False when the engine could not judge it (the client then applies its fail-open policy); ``ask_id`` names the question put to the person.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `ask_id` | text or null | no | Reserved for an ask decision: the engine does not send ask yet, so this is always null today. |
| `checked` | true or false | no | False when the engine could not judge the action; your client's fail-open policy then decides. |
| `decision` | `allow` \| `flag` \| `ask` \| `block` | yes | What to do with the action: allow it, flag it (run it but report) or block it; ask is in the contract but not sent yet. |
| `doc_url` | text | no | A help page about this verdict; empty when there is none. |
| `findings` | list of [Finding](records.md#finding) | no | Every finding behind the decision; empty when the action is clean. |
| `message` | text | no | The words to show the agent or person about this verdict; empty when there is nothing to say. |
| `overridden` | true or false | no | True when a local override on this machine turned a block into a flag. |
| `reason` | text | no | Why, in a few words: the first finding's title; empty when nothing was found. |

## WatchSuggestion

A watch rule pre-filled from one stored finding (``watch``: a host or a package to watch before blocking): ``suggested`` False when the finding names neither, or is a watch rule's own finding; else its ``kind`` ("host" or "package"), the normalised ``value`` and a ``note`` naming the finding.

| Field | Type | Always there | What it holds |
|---|---|---|---|
| `kind` | text | no | What to watch: host or package; empty when nothing is suggested. |
| `note` | text | no | A note naming the finding the suggestion came from; empty when nothing is suggested. |
| `suggested` | true or false | no | False when the finding names no host or package to watch, or is a watch rule's own finding. |
| `value` | text | no | The host or package name to watch, normalised; empty when nothing is suggested. |
