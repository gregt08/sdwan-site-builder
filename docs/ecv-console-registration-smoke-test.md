# EC-V console registration smoke test — live calibration

Date: 2026-12-16 UTC  
Site / box: `BER1` standalone test site — EC01 (`berkley-taylor-ecv01`), EVE console port `57741`  
Purpose: walk the documented EC-V registration sequence by hand on a live factory-configured EC-V before relying on the automated retry path.

## Pre-state

- `show system registration`: Account Key, Account Name, Appliance Group Name, and Appliance Site Name all blank.
- Orchestrator `/appliance/discovered`: no `BER1-EC01` row.
- Portal account config was read in-process from `GET /gms/rest/spPortal/config`; the key and account name were never printed or written down.

## Live sequence observed

1. Connect to the console and nudge with a newline → `silverpeak-eaca16 login:`
2. Send `admin` → `Password:`
3. Send `admin` → `silverpeak-eaca16 > ` (operator)
4. Send `enable` → `silverpeak-eaca16 # ` (privileged)
5. Send `show system registration` → registration fields blank
6. Send `configure terminal` → **`silverpeak-eaca16 (config) # `** (note the space between `(config)` and `#`)
7. Send `system registration <key> "<account>" <group> <tag>` with the key/account read in-process, group `Unassigned` (the value returned by `GET /gms/rest/spPortal/config` as `registration.group`), and tag `BER1-EC01` → prompt returns to `silverpeak-eaca16 (config) # `
8. Send `exit` → `silverpeak-eaca16 # `
9. Send `write memory` → `silverpeak-eaca16 # ` (~0.8 s)
10. Send `show system registration` → Account Key present, Account Name present, Appliance Group Name `Unassigned`, Appliance Site Name `BER1-EC01`

The command echo was suppressed; this document records only the sequence, prompt forms, and non-secret state.

## Orchestrator readback

After the `GET /gms/rest/appliance/discovered` refresh, the row appeared:

- row id `231`, portalObjectId `6b231bd3a0fa81676106e595`
- hostname `silverpeak-eaca16`
- first read: serial `000000000000`, site blank
- settled read: serial `00-1B-BC-46-34-20`, site `BER1-EC01`, ip `192.168.254.121`
- `approved: false`, `denied: false`; groupName blank until approval

The zero-serial/blank-site row was transient — the discovery gate must keep polling and must not treat a zero serial as success.

## Findings

- The live configure-mode prompt is **`... (config) # `** with a space before `#`. The prior `PROMPT_CONF = "(config)#"` calibration did not match it; because the privileged landmark is `" #"`, `_console_login` could mistake a console left in configure mode for an already-privileged console and skip the `exit`. Both the live spaced form and the legacy compact form are now recognized; configure-mode detection runs before the privileged-landmark check.
- `write memory` is a privileged command and must follow `exit` from configure mode.
- The Site argument is the fourth positional token and lands in Orchestrator `applianceInfo.site` as `BER1-EC01`.
- A freshly registered EC-V can appear first with serial `000000000000` and a blank site, then settle to its serial and tag on a later discovery poll.

The tty was returned to `silverpeak-eaca16 login:`. No Orchestrator approval, preconfig apply, or teardown was performed by this smoke test.

## Fresh-lab first-boot addendum (2026-12-17 UTC)

After deleting the BER1 lab and rebuilding from a fresh factory template, the console reached `login:` about 15 s after node start, but after `admin` / `Password:` / `admin` it took **23.85 s** to return the operator `> ` prompt. The shared login helper used a 20 s read timeout for that transition, so `mac_assign` failed with `console never showed '> ' within 20s (last output: ' \r\n')` on a healthy box.

The login ladder now uses a dedicated `LOGIN_RESPONSE_TIMEOUT_S = 60.0` for post-input responses (`Password:`, operator `> `, privileged `# `, and configure-mode `exit`), while ordinary post-login reads keep the 20 s budget. Diagnostic note: the failing build's lab file was not modified by the stage; the login-response timeout is the observed defect.
