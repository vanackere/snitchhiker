---
title: Prompts
description: "Being asked about connections no rule decides: when the daemon asks, what a prompt offers, answering, timeouts, and what happens when nobody listens."
sidebar:
  order: 2
---

With `no_match = "ask"` in the [configuration](/reference/configuration/#no_match) (the default), a connection no rule decides isn't dropped or let through: its first packet is held while the connected clients are asked. The answer decides it, and can leave a rule behind so the question isn't asked again.

The desktop app and the [Android app](/install/android/) are the usual ways to answer; the [command line](/reference/cli/#prompts) can as well.

## In the desktop app

![Two versions of claude waiting as one prompt, in the prompt window with its Program menu open: every version, this file only, or any program](../../../assets/screenshots/prompts-light.png)

A prompt opens the **prompt window**, whether or not the app's main window is open. It is an ordinary window, placed and sized by your window manager like any other, with the `app_id` `snitchhiker-prompt` for its rules; what doesn't fit scrolls. A tiling window manager puts it in its layout unless told to float it; with sway:

```text
for_window [app_id="snitchhiker-prompt"] floating enable
# optional: don't let it take the keyboard as it opens
no_focus [app_id="snitchhiker-prompt"]
```

The prompts of every node wait in it one after another (*1 of 3*). *Later* (or closing it) puts it away until a new prompt comes; **Prompts** in the app's sidebar, which counts the prompts waiting, opens it again, as do the tray icon, the sign above the app's pages and a prompt's notification (*Allow once*, *Deny*, or a click to open it).

Closing the app's window leaves the app running in the tray: prompts still come. The tray icon's menu opens the window again, as does starting the app again, and *Quit* ends the app: with no other client to answer, prompts that wait time out, and `no_client` decides the new connections that would ask. Without a tray, closing the last window ends the app.

A prompt shows who connects where and how long is left to answer, and the rule to leave as four fields, each a menu of its choices from narrowest to broadest, the narrowest chosen:

| Field | Choices |
| --- | --- |
| Program | every version (`claude, any version`), this file only, any program |
| To | the host (`api.example.com`), its domain (`*.example.com`), the address, its /24 (or /64), anywhere |
| Port | this port, any port |
| User | this user (`as ada`), any user |

So the narrowest rule takes no choosing at all; a rule naming neither a program nor a destination can't be made from a prompt. A container's or a VM's prompt offers its suggestions as a list instead. Then:

- *Allow rule* (Alt+A) and *Deny rule* (Alt+D) leave the rule, for the duration chosen (forever unless changed);
- *Allow once* (Alt+O) and *Reject once* (Alt+R) decide only the connections waiting.

While the pointer is over a prompt, or it is clicked, its countdown holds: the app asks the node for more time (up to 10 minutes after the prompt opened), so a careful choice isn't cut short. The buttons and keys arm only after a moment, and only in the focused window, and the keys need Alt: a window manager may give the window the keyboard as it opens, and text typed for another window must not answer it.

If the node enforces but `no_match` isn't `ask`, no prompt ever appears and what no rule decides is dropped (or allowed) silently: the app says so above every page and offers to ask instead.

A notification's actions decide only the connections waiting, once: no rule is made from outside the app's window.

## When the daemon asks

A connection is held for a prompt when all of these hold:

- the daemon enforces (`mode = "enforce"`; in monitor mode everything passes and nothing is asked);
- no rule matches the connection;
- `no_match = "ask"`;
- at least one client is listening for prompts.

With nobody listening, `no_client` decides at once (`deny` by default), so a machine nobody is watching doesn't hold connections for the length of a timeout.

## One question per destination

Connections of the same program and user to the same destination, port and protocol share one prompt. A burst of parallel connections, and the retransmitted SYNs of a held one, make one question, and one answer decides all of them. "The same program" is the program as its rule names it (below): versions of a program running side by side, such as an old session of `claude` still on `2.1.330` and a new one on `2.1.332`, are one question, and the prompt lists the executables waiting.

When the rules change while prompts wait (a rule made by answering one of them, or by hand), the prompts the rules now decide are decided as they say: answering one question with a rule wide enough for the others answers them too. Different questions are independent: a prompt left open doesn't hold up others, and nothing else gets a default answer because something is already being asked.

## What a prompt offers

A prompt says which program, run by which user, connects where, and offers rules from narrowest to broadest:

```text
prompt 7: /home/ada/.local/share/claude/versions/2.0.31/claude (uid 1000 ada) -> api.example.com:443 proto 6, 1 waiting
  0: claude → api.example.com:443 as ada
  1: claude → api.example.com:443
  2: claude → api.example.com, any port
  3: claude → *.example.com:443 (broad)
  4: claude → 192.0.2.10:443
  5: claude → 192.0.2.0/24:443 (broad)
  6: claude → anywhere (broad)
  7: any program → api.example.com:443 (broad)
```

- The **program** is its path with version numbers and hashes replaced by `*` and the user's home by `{home}`. Here: `glob:{home}/.local/share/claude/versions/*/claude`. The rule then survives updates of the program and covers it for every user. It is named after what it is: a file named after its version (`…/claude/versions/2.1.332`) is called after the directory that names it, `claude`.
- The **user**: the first suggestion is limited to the user who connects (on the host; a container's users are its own).
- The **destination** is the name the program itself looked up for the address, or the address when it looked none up.
- The **address** and its network (a /24, or a /64 for IPv6) are offered for services reached by address, or that move between addresses of one range.
- **Broad** suggestions allow more than this destination for this program. The first suggestion is never broad: the quickest answer makes the narrowest rule.

A prompt also warns when the program's executable belongs to a user other than root, or its group or others may write it: a rule for that path covers whatever is written there later.

## Answering

An answer is an action (`allow`, `deny`, `reject`), a duration and the rule to make:

| Duration | The rule |
| --- | --- |
| once | none: only the connections waiting now are decided |
| until restart | lasts until the daemon restarts; never written to disk |
| hour, 12 hours | expires then |
| forever | stays (the default on the command line) |

Rules from the shorter durations are temporary: the app's Rules page lists them under **Temporary**, with when each ends ([Rules that expire](/guides/rules/#rules-that-expire)).

The rule is made from the chosen suggestion, or from conditions the client gives of its own, in the normal tier.

It goes in the program's folder, `Apps/<program>`, which is scoped to the program: the folder says which program, and its rules say only where it may connect. The folder is made by the first rule for the program and reused by the next ones; programs of the same name at different paths get folders of their own (`python3`, `python3 2`). A rule for any program stays at the top level. A client can name another folder instead. Every listening client is told the prompt was resolved, by whom, and which rule it made, and closes its copy of the question.

```bash
sudo snitchhiker prompts watch                         # print prompts as they open and close
sudo snitchhiker prompts answer 7 allow                # suggestion 0, forever
sudo snitchhiker prompts answer 7 reject --suggestion 5 --duration hour
```

## Timeouts

A prompt waits `prompt_timeout_secs` (30 by default); then `on_timeout` (`deny` by default) decides its connections, without making a rule. A client can give it more time while someone is choosing (the app does while its card is used), up to 10 minutes after it opened. The program's own connect timeout may be shorter: a program that gives up before the answer simply retries, and the retry joins the same prompt, or is decided by the rule the answer made.

## In the history

Every connection a prompt decided is recorded as decided by a prompt (with the rule it made, if any) or by a timeout.
