# The Blackbox SDK

The SDK lets your own program work with Blackbox, the security layer that watches what AI agents
do on this machine. Your program can ask before it acts (is this safe to do?) and get the same
answer every protected agent gets. It can also read what Blackbox found, see your agents and
manage protection.

There is one client for Python and one for TypeScript. They work the same way.

> **Blackbox 1.10 is not released yet.** The SDK ships with Blackbox 1.10, the first version that
> serves the SDK's API in full. Until it is out, run everything against the [test engine](testing.md#run-these-pages-against-the-test-engine):
> every sample in these pages works with it. Where a page says "in Blackbox 1.10", that is how
> the released Blackbox will behave; today only the test engine behaves that way.

## Get started

1. [Quickstart](quickstart.md): your first check in five minutes.
2. [Connect](connect.md): how your program finds Blackbox. There is nothing to paste.

## Guides

- [Check an action](check-an-action.md): ask before you run a command or write a file.
- [Protect your own agent](protect-your-agent.md): put every action of your bot through Blackbox.
- [Read findings](findings.md): what Blackbox found, a page at a time, and the conversation around it.
- [See your agents](agents.md): which agents are here, their sessions and whether they are protected.
- [Shields](shields.md): File Shield and Network Shield.
- [Permissions, asks and approvals](permissions.md): what agents may do, and changes that wait for the person.
- [Settings, protection and the threat graph](settings.md): including who may read conversation text.
- [Follow events](events.md): new findings and asks as they happen.
- [Test your code](testing.md): a test engine that needs no Blackbox install.

## Concepts

- [Verdicts and failures](concepts.md): what an answer means, and what happens when Blackbox is not there.
- [Security notes](security.md): what Blackbox guarantees, and what your program must do.
- [How the SDK is designed, and how it compares](design.md): with Docker, Stripe, Kubernetes, Tailscale and Ollama.

## Reference

- [HTTP API reference](reference/README.md): every operation and record, generated from the API contract.
- [Error help](errors/README.md): what each error code means and what to do.
- [Versions, changes and deprecation](versioning.md), and the [changelog](../../sdk/CHANGELOG.md).

## Example apps

Two small, whole programs, each in Python and TypeScript. A test runs them against the test
engine, so they always work as written.

- **Live findings monitor**: prints every finding as it happens, resumes after Blackbox comes
  back, and says when events were missed.
  [Python](../../sdk/example_apps/python/findings_monitor.py) · [TypeScript](../../sdk/example_apps/typescript/findings_monitor.ts)
- **Guarded bot**: your own agent, protected in a few lines. It runs allowed commands, refuses
  blocked ones and says why, and runs or refuses when Blackbox is down (`--fail-closed`).
  [Python](../../sdk/example_apps/python/guarded_bot.py) · [TypeScript](../../sdk/example_apps/typescript/guarded_bot.ts)

## What you need

- Blackbox, the release this SDK ships in or a newer one, running on the same computer (the client
  checks it: `MIN_ENGINE_VERSION`). Until 1.10 is out, use the [test engine](testing.md).
- Python 3.9 or newer, or Node 20 or newer.

## What the SDK will not do

- It never talks to another computer. It only reaches Blackbox on this one (127.0.0.1).
- It sends nothing to anyone else. There is no telemetry.
- In Blackbox 1.10, it cannot make protection weaker without the person saying yes.

## Licence

The SDK is licensed under MIT.
