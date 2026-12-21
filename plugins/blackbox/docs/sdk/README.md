# The Blackbox SDK

The SDK lets your program ask Blackbox one question before it acts: is this safe to do?
Blackbox gives the same answer every protected agent gets.

There is one client for Python and one for TypeScript. They work the same way.

## Start here

1. [Quickstart](quickstart.md): your first check in five minutes.
2. [Connect](connect.md): how your program finds Blackbox. There is nothing to paste.
3. [Check an action](check-an-action.md): ask before you run a command or write a file.
4. [Protect your own agent](protect-your-agent.md): put every action of your bot through Blackbox.
5. [Verdicts and failures](concepts.md): what an answer means, and what happens when Blackbox is not there.
6. [Test your code](testing.md): a test engine that needs no Blackbox install.

## What you need

- Blackbox 1.10 or newer, running on the same computer.
  Without it, you can still try everything with the [test engine](testing.md).
- Python 3.9 or newer, or Node 20 or newer.

## What the SDK will not do

- It never talks to another computer. It only reaches Blackbox on this one (127.0.0.1).
- It sends nothing to anyone else. There is no telemetry.
- It cannot make protection weaker without the person saying yes.

## Versions and changes

- [Changelog](../../sdk/CHANGELOG.md): every change to the clients and the API, newest first.
- Versioning: the API's version is in its path (`/api/v1`), and v1 only ever grows: nothing is
  removed or changed under you. The clients use semantic versioning, and `connect()` tells you
  in plain words when Blackbox is too old for them. The full policy is at the top of the changelog.
