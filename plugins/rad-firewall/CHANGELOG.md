# Rad Firewall

## 0.2.1

### Changed

- Load table snapshots together and reuse them within each host tab. Refresh, changing targets or closing the tab clears the previous snapshots.
- Show the snapshot time. Keep validation, trials and full ruleset exports live.

## 0.2.0

### Added

- Native Termix switches and folder defaults for access, discovery and editing.
- Automatic discovery of running Proxmox LXCs with names, numeric IDs and optional per-node restrictions.
- Existing explicit host settings and manual CT lists are preserved.

## 0.1.0

### Added

- Distinct rad-firewall identity so the plugin can coexist with the official Termix Firewall.

- Initial release with live nftables inspection, guided and native rule editing, backups, timed rollback, and Proxmox LXC support.
