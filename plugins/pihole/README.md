# Pi-hole for Termix

A standalone Termix plugin for **Pi-hole v6**. Mark a host as Pi-hole, sign in with a password or application password, and manage it from its tab or bottom companion panel.

## Install

Requires Termix 26.11.2 or later with plugin API 2.

Add the [registry index](https://raw.githubusercontent.com/RadNotRed/termix-plugins/main/termix/index.json) in **Plugins → Registries → Add registry**. Compare the key fingerprint with the publisher's, trust the registry, then install **Pi-hole** from **Browse**. Turn on **Update on its own** in the plugin settings to receive compatible updates from this registry. Updates that request new capabilities require approval.

To test a local build, use Node.js 24 and run:

```sh
npm ci
npm test
npm run typecheck
npm run build
npm run pack
```

Enable Termix's plugin developer mode and select the generated `pihole-0.2.1.tmxplug` under **Plugins → Install from file**. Use the registry installation for release updates.

## Set up

1. Add or edit a Termix host. Open its **Pi-hole** settings and enable Pi-hole.
2. Set its web address, for example `http://192.168.1.11`, including any custom port or reverse proxy prefix. Blank uses the host address over HTTP. Save the host.
3. Select **Pi-hole** from the host menu. Enter the Pi-hole web password or application password. For ordinary passwords protected by 2FA, enter a current six-digit code too.
4. Optionally remember an **application password** for your account. Generate it in Pi-hole under **Settings → Web interface / API**. Otherwise only the live API session is retained; an expired session requires signing in again.
5. For a bottom panel, open the Pi-hole companion from the panel bar on a tab belonging to that host. The full dashboard is available from its **Open dashboard** button. Add **Pi-hole instances** in the Termix dashboard’s edit mode for an overview.

Requests originate from the Termix server, not the browser. The server must reach Pi-hole; `pi.hole` may resolve differently there. HTTPS certificates must be trusted by that server. Use HTTPS when credentials cross an untrusted network.

## Features

- Total and blocked queries, blocked percentage, active clients and gravity size.
- 24-hour activity graph, top requested/blocked domains and clients, searchable recent queries with a configurable row limit.
- Enable blocking or pause for 30 seconds, 1 minute, 5 minutes, 1 hour, or indefinitely.
- Add/remove exact or regex allow/deny rules.
- System utilization and uptime, local and latest-reported Core/Web/FTL versions.
- Confirmed gravity refresh (blocklist update) and DNS restart.
- Confirmed **software upgrade over SSH**, only if enabled on that host. This runs the fixed `pihole -up` command as root or through `sudo -n`. It requires working Termix SSH credentials and the SSH host must be the same Pi-hole as the web address. Docker/Podman container images belong to their deployment manager and are refused here; native installations inside Proxmox LXC use the normal SSH upgrade. The console below the maintenance controls shows the upgrade output as it arrives. No automatic upgrades run.

The plugin uses the Termix instance serving its view. When using a linked desktop, install it on the linked server for a server-managed deployment. Stats refresh while visible, normally every 30 seconds (configurable for the tab/panel). Optional endpoint failures are reported without hiding the available stats. Pi-hole privacy settings can limit query information. Version availability comes from Pi-hole’s own version reporting; this plugin does not force remote version checks.

## Credentials and permissions

Pi-hole v6 uses sessions; v5 API keys and the v5 API are not supported. API sessions remain on the server. Remembered passwords are encrypted by Termix for the acting user, never placed in host settings or browser storage, and are not automatically shared with other users of that host. Signing out removes the remembered credential. The plugin retires idle Pi-hole sessions after 15 minutes while its process runs. Termix can stop an idle plugin process earlier, which also ends transient sign-ins. Changing the Pi-hole URL invalidates the cached session and requires an explicit login at the new address; saved passwords are never forwarded to a different endpoint.

Each request checks Termix host access. Reads and sign-in require **view** access; DNS changes, domain rules and maintenance require **manage** access. Pi-hole itself may further restrict application-password actions. All mutating maintenance actions require confirmation and are serialized per host. The plugin requests outbound network, host read, own secrets, HTTP routes and UI capabilities; optional software upgrades additionally need SSH and credential use capabilities.

## Development

```sh
npm run dev -- --server http://localhost:8080 --key YOUR_TERMIX_API_KEY
```

Keep keys out of git. Tests use simulated Pi-hole HTTP endpoints and a mocked Termix SDK context. See `docs/index.md` for operating notes.
