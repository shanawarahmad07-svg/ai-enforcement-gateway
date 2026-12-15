# Agent-host egress control

The gateway can only be a control if the agent cannot reach the provider
directly. This directory holds a minimal, auditable host firewall for the
**agent host** (the machine running the model or tool process), not for the
gateway host.

Two independent facts matter:

1. **Credential placement.** The provider credential lives in the gateway, never
   in the agent. This is already how the reference deployment works and it is
   what `coverage` reports as `PROTECTED`.
2. **Network reachability.** Even without a credential, an agent that can reach
   the provider's API can retry, probe, or use a credential it obtained some
   other way. Egress control removes that path.

Item 1 is code. Item 2 is the file here. Neither replaces the other.

## What the ruleset does

`agent-egress.nft` is a template for a Linux agent host:

- default `output` policy is `drop`;
- loopback and established/related traffic is allowed;
- DNS is allowed only to the resolver you name (the gateway host, ideally);
- only the gateway's IP and port are reachable;
- SSH from an optional admin CIDR is allowed so you do not lock yourself out;
- everything else is counted and rejected.

## Usage

```sh
sudo GATEWAY_IP=10.0.0.10 GATEWAY_PORT=8443 sh apply.sh          # dry run
sudo GATEWAY_IP=10.0.0.10 GATEWAY_PORT=8443 APPLY=1 sh apply.sh  # apply
```

`apply.sh` renders the template, runs `nft -c -f` (syntax check) and only then
applies it. It is idempotent: it replaces the `aeg_egress` table if it exists.
It refuses to apply when `GATEWAY_IP` is empty, because an empty allowlist plus
`policy drop` would cut the host off from everything.

Rollback, without rebooting:

```sh
sudo nft delete table inet aeg_egress
```

## Truth limits

- **This has not been run on a real network here.** There is no VM in this
  environment. The template and the script are syntax-checked in CI only when
  `nft` is present; treat them as a reviewed starting point, not proof.
- **IP allowlisting is coarse.** Providers behind a CDN share addresses, so a
  strict IP allowlist can be either too wide or break at any time. If the
  provider is CDN-fronted, prefer a forward proxy with a domain allowlist and
  block direct egress entirely.
- **DNS is the usual leak.** Resolving a name is not sending data, but a
  crafted hostname can exfiltrate. Point the agent at a resolver you control,
  or resolve ahead of time and pin addresses.
- **This does not stop a privileged local process.** Root on the agent host can
  remove the rules. Egress control is defense in depth against a compromised
  agent, not against an attacker who already owns the host.
- **The gateway host needs its own policy.** It should accept inbound only on
  its TLS port and reach only the provider, the database and the audit
  receiver.
