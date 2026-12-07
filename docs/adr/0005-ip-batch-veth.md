# ADR 0005: `ip -batch` for workspace veth setup over rtnetlink

## Status

Accepted.

## Context

Workspace networking shells out to `ip` to build veth pairs, attach them
to the bridge, and set isolation. A plan item proposed replacing that with
an rtnetlink client so no process is spawned for standard workspace
networking.

## Decision

Keep `ip -batch`, one process per side, and do not take the rtnetlink
dependency.

A start runs two `ip` processes for the whole of workspace networking at a
spawn floor of about 4.5 ms each, so the total a netlink client could
remove is under 10 ms of a start that measures about 205 ms. What it would
not remove is the kernel's own work: measured on this host, one veth pair
created and deleted costs 33 ms of kernel time against a 17 ms floor for
the two spawns that did it. Against 10 ms stand several hundred lines of
hand-rolled netlink, or an async runtime the project does not otherwise
depend on, on the path that decides a workspace's network isolation. The
completion criterion is already met: `ip -batch` reads its script from
standard input and no shell is involved.

Two shape choices carry most of the remaining time and stay:

- The peer is created directly inside the workspace's network namespace
  (`peer name eth0 netns <pid>`) rather than created here and moved. Moving
  an interface between namespaces is the expensive half of building a pair:
  64.5 ms created-here-and-moved against 24.1 ms with the peer already in
  place, both including the deletion that follows. Naming the peer by its
  final name makes this possible: it is `eth0` inside a namespace the
  session created, where nothing else exists, so there is no collision and
  no rename afterwards.
- Port isolation goes through `ip`'s `bridge_slave` type rather than the
  separate `bridge` utility, so the host side stays one process. The
  `bridge` subcommand cannot be reached from an `ip` batch, and that second
  spawn cost as much as everything else on this side put together.

## Consequences

- `src/network/veth.rs` stays a batch-script builder; re-measure before
  revisiting.
- If `ip` ever leaves the expected toolset, this decision reopens with it.
