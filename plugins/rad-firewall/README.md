# Rad Firewall for Termix

Inspect Linux nftables from a saved SSH host or from a Proxmox host with LXC guests. Changes stay in a draft until you start a trial. Installing this plugin does not change firewall rules.

## Connect

1. Install **Rad Firewall** from the [RadNotRed registry](https://raw.githubusercontent.com/RadNotRed/termix-plugins/main/termix/index.json) in Termix 26.11.2 or later.
2. Edit a Linux SSH host you own. Enable **Rad Firewall**. Start with editing off.
3. For Proxmox, enter the numeric IDs of the containers you administer, separated by commas. Leave the field empty for ordinary Linux hosts. Save.
4. Open **Rad Firewall** from the host menu. Select the SSH host or a CT. The target name and nft version appear above the tables.

The target needs Python 3.9+, nft and root privileges. Termix uses its saved SSH connection, including noninteractive sudo if necessary. Proxmox targets use pct exec and do not need an SSH server in the guest. Only the host owner with manage access can use the plugin. Never grant unrestricted passwordless Python or pct access to an untrusted account. Both are root-equivalent. No agent or extra listening port is installed.

## Inspect and export

Choose a family and table. Search rules by address, interface, chain, port, verdict or comment. **Live counters** shows the current snapshot including handles and configured counters. Refresh to resample. **Editor** shows the native table including sets, chain priorities and policy. The guided view works best on standard one-rule-per-line output. Use the native editor for complex constructs.

**Export table** saves your draft as a single .nft table. **Export all** saves the full live ruleset for reference, including manager-owned tables. **Load file** extracts only the selected matching table from a normal nft listing or a table export. It does not execute shell scripts, global flushes or includes. Maximum import size is 4 MiB, with a 48 KiB limit on a single editable table.

## Make a change

Enable editing in the host settings. Add a rule, enter an address or subnet, interface, protocol, ports or ranges and verdict. Check the generated expression. Rules append at the end, so move them above matching terminal drops where needed. Edit, duplicate, reorder, remove or undo changes before review. New inet tables start with custom_ and are runtime-only.

**Review changes** validates the proposed replacement and the inverse transaction with nft on the target. Review the diff, then start a **90-second trial**. The target arms a systemd timer before changing the selected table. Test a new SSH connection and all affected services, then keep or undo the change. If you lose access, wait for automatic rollback. Only one trial runs per target. Reload after expiry. A reboot cancels transient timers and reloads the machine's normal boot configuration.

Applying a draft replaces one table atomically. Counters, handles, dynamic sets and other runtime state may reset. Avoid editing tables with active dynamic state or another writer. Make sure you have console access. A timer cannot protect against every host failure. Do not change the same table outside Termix during a trial.

## Persistence and recovery

By default, changes affect runtime only. For supported dedicated startup files, select the checkbox beside the detected path before validation. Confirmation replaces that file with a normalized table and its scoped delete/recreate preamble. Original source comments and formatting may be lost. Supported files are root-owned, single-table .nft files under /etc or one directory below it, loaded directly by a local systemd service with nft -f. Verify the displayed path and that the service is enabled. Shared startup files are never rewritten.

**Backups** loads a saved policy as a draft. Snapshots live under /var/lib/termix-firewall on the target and are retained until you remove them. Pre-confirmation startup file copies have a -feed suffix. Trial metadata is under /run/termix-firewall. Keep an independent backup before significant changes.

## Scope

Common Docker, iptables-nft, firewalld and system table names are protected. The name filter cannot identify every third-party table. Edit only policies you own. The plugin does not manage legacy iptables, Windows Rad Firewall, Proxmox cluster policy or Docker publishing settings. An accept in one table does not imply a port is reachable through every other firewall.

## Development

Run `npm ci`, `npm test`, `npm run typecheck`, `npm run build` and `npm run pack` on Node 24. On Linux, `ISOLATED_NFT=1 python3 tests/agent_test.py -v` creates a private user and network namespace and exercises nft transactions. The integration test captures the systemd timer command and invokes its callback directly.
