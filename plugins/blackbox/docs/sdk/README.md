# The Blackbox SDK

The SDK lets your program ask Blackbox one question before it acts: is this safe to do?
Blackbox gives the same answer every protected agent gets.

There is one client for Python and one for TypeScript. They work the same way.

## Start here

1. [Quickstart](quickstart.md): your first check in five minutes.
2. [Connect](connect.md): how your program finds Blackbox. There is nothing to paste.
3. [Check an action](check-an-action.md): ask before you run a command or write a file.
4. [Verdicts and failures](concepts.md): what an answer means, and what happens when Blackbox is not there.

## What you need

- Blackbox 1.10 or newer, running on the same computer.
  Without it, you can still try everything with the test engine (see the Quickstart).
- Python 3.11 or newer, or Node 20 or newer.

## What the SDK will not do

- It never talks to another computer. It only reaches Blackbox on this one (127.0.0.1).
- It sends nothing to anyone else. There is no telemetry.
- It cannot make protection weaker without the person saying yes.
