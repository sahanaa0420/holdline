# Security policy

holdline is a security tool, so reports are especially welcome.

## Reporting a vulnerability

Please report privately through GitHub: **Security → Report a vulnerability** on this repository. Do not open a public issue for a bypass.

A useful report says which rule or guarantee it defeats (see "How it decides" and "What it does not protect" in the README), the client and server setup, and the smallest sequence of MCP calls that reproduces it.

Expect an acknowledgement within a few days. Fixes ship as a new release with a note in the changelog, and reporters are credited unless they ask not to be.

## Scope

In scope: anything that lets a mediated MCP call reach a destination the rules should have held, a release path that does not go through a person, policy or state changes that take effect without confirmation, and secrets leaking from the vault through holdline.

Out of scope: the limits the README lists under "What it does not protect", such as unmediated built-in client tools or a same-user shell with no sandbox.
