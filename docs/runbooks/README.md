# Incident runbooks

These runbooks cover the five incidents named in `plans/archive/PHASE-6.md` and
`plans/USER-MISTAKES.md` section L:

| Runbook | Incident |
| --- | --- |
| [`lost-device.md`](lost-device.md) | A principal or member device is lost or stolen. |
| [`lost-recovery-share.md`](lost-recovery-share.md) | A Keep recovery share is lost or stolen. |
| [`compromised-publisher.md`](compromised-publisher.md) | A Town Publisher key is compromised. |
| [`compromised-tak.md`](compromised-tak.md) | The offline Town Authority Key is compromised. |
| [`pds-in-rotation-keys.md`](pds-in-rotation-keys.md) | The PDS remains in `did:plc` `rotationKeys`. |

Every runbook uses the same structure: symptoms, immediate containment, exact
commands, verification, and residual risk.

## Rules that apply to every runbook

- Never put a secret in argv, an environment variable, a shell profile, a chat,
  or an issue. The CLI reads key material from protected files; app passwords,
  OAuth tokens, DPoP seeds, and recovery shares are never command arguments.
- Work from a trusted machine. A compromised host can capture every key you
  use, including the TAK.
- Preserve evidence before wiping, reinstalling, or deleting records. If the
  device is unsafe to keep, preserve an encrypted image or the relevant logs
  first when that is safe and lawful.
- The current CLI reads and writes a local replica for Town, Castle, and Keep.
  The PDS and Space adapters are library paths. A runbook that says "publish"
  means the local replica unless it explicitly uses a network command.
- `--dry-run` performs preflight and writes nothing. Use it before every
  destructive command. Typed confirmation phrases are still required.
- Data goes to stdout, diagnostics to stderr. Exit codes are `0` success,
  `1` usage, `2` config, `3` auth, `4` verification, `5` conflict,
  `6` resource limit, `7` not found, `8` transport, and `9` internal.

## Limitations these runbooks cannot remove

- A lost signer file may contain the TAK, Publisher, and device keys together.
  If so, the incident is not only a device loss. Escalate to the Publisher and
  TAK runbooks.
- A removed member or device keeps old epoch keys and old plaintext. Revocation
  stops future access only.
- The recovery shares can prove the quorum can recover epoch keys, but the
  current CLI has no clean-device enrollment command. Keep a protected offline
  copy of the signer material as part of the recovery plan.
- `keep resplit` is shipped and requires the typed phrase
  `resplit keep recovery`; it does not read the old share set.
- `--allow-placeholder-namespace` is shipped. Writes to `dev.keytog.*` are
  blocked without it, and warned on every write when it is set.
- There is no external anchor, external timestamp, or trusted clock. A
  compromised Publisher can claim an earlier `issuedAt`.
