# Termix Plugins

Community plugins for Termix 26.11.2 and later.

- [Pi-hole](plugins/pihole) monitors and manages Pi-hole v6 from Termix.
- [Rad Firewall](plugins/rad-firewall) inspects and edits nftables policies over SSH, including Proxmox LXCs.

## Install

Add this URL in **Plugins → Registries → Add registry**, verify the signing fingerprint, then install a plugin from **Browse**.

```text
https://raw.githubusercontent.com/RadNotRed/termix-plugins/main/termix/index.json
```

Turn on **Update on its own** in a plugin’s settings to receive compatible releases from this registry. Updates that request new capabilities require approval.

## Develop and release

Check new IDs against the [official registry](https://raw.githubusercontent.com/Termix-SSH/Termix-Registry/main/official/index.json) and bundled plugins first. Termix hides custom plugins that reuse these IDs, even when correctly signed.

Keep each plugin in `plugins/<id>/` with its own manifest, npm package and lockfile, and changelog. The directory name must match the manifest ID. Run the plugin’s build and tests from its own directory.

Tag a commit on `main` with `<id>-v<version>`, for example `pihole-v0.2.0`, and push the tag. Keep the manifest version, npm package and lockfile versions, and latest changelog heading in sync. The release workflow tests and signs that plugin, publishes its assets, and adds the verified download to [the shared registry](termix/index.json). If a release is published but the index update fails, rerun the workflow for the same tag.

Publishing uses the `TERMIX_PLUGIN_SIGNING_KEY` Actions secret and the `TERMIX_PLUGIN_PUBLIC_KEY` Actions variable. Keep the same Ed25519 key across releases so Termix can recognize the registry.
