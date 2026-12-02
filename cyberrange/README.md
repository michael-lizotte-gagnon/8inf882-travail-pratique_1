# Local CyberRange

This scaffold runs MITRE Caldera, a Wazuh 4.12 manager, a Linux target with
a Wazuh agent and SSH server, and a separate Linux red machine. The red
machine has no Wazuh agent or syslog. The manager writes alerts to local
files; an indexer and Wazuh dashboard are not included. The agent monitors
the target container, not the Podman VM or Windows host.

The range network is internal. Only Caldera's web interface is published,
on `127.0.0.1:8888`; SSH and Wazuh enrollment are not published to the host.
Do not connect this deliberately vulnerable lab to other networks. Wazuh
automatic enrollment is unauthenticated within the range network.

## Setup on Windows

From this directory, with Git, Podman, and a Compose provider installed:

```powershell
git -c core.autocrlf=false clone --branch 5.1.0 --depth 1 --recurse-submodules --shallow-submodules https://github.com/mitre/caldera.git vendor\caldera
@(
  'LAB_SSH_PASSWORD=choose-a-target-lab-password'
  'LAB_SSH_RED_PASSWORD=choose-a-red-lab-password'
) | Set-Content -Encoding ascii .env
podman compose up -d --build
```

If Podman cannot connect, check `podman system connection list` and select a
running connection with `podman --connection <name> compose ...`.

The initial build downloads Caldera and Wazuh dependencies and can take a
while. This Caldera image builds the Linux Sandcat payload only; it does not
include the optional Atomic or Emu payloads. Ensure the selected Podman
machine is running and has enough disk, memory, and CPU for the build. Do
not use real passwords: the lab passwords are stored in `.env` and are
visible in container configuration.

Caldera is at <http://127.0.0.1:8888>. The range generates unique Caldera
credentials on first startup and stores them in the `caldera-state` volume.
To view the red user password:

```powershell
podman compose exec caldera python3 -c "import yaml; print(yaml.safe_load(open('/range/state/local.yml'))['users']['red']['red'])"
```

The username is `red`. Compose starts an unprivileged Sandcat agent as `lab`
on the red machine. It retries the download while Caldera is starting. Check
the Agents page or inspect its log with:

```powershell
podman compose exec linux-red tail -f /home/lab/sandcat.log
```

Only deploy agents to the lab.

## Parse Hydra credentials

After changing the Caldera mount, recreate Caldera with
`podman compose up -d --no-deps caldera`. This interrupts active operations.
In the SSH Brute Force ability's Linux `sh` executor, add a parser:

| Field | Value |
| --- | --- |
| Parser Module | `plugins.stockpile.app.parsers.hydra` |
| Output Source | `host.user.name` |
| Output Edge | `has_password` |
| Output Target | `host.user.password` |

Set the executor timeout long enough for Hydra to finish. The parser also
produces `target.ssh.host` linked to the username by `has_user`. Only the
first Hydra result, verified by SSH, is parsed. In a later ability, reference
`#{target.ssh.host}`, `#{host.user.name}`, and `#{host.user.password}` and add
two `plugins.stockpile.app.requirements.basic` requirements:

| Source | Edge | Target |
| --- | --- | --- |
| `target.ssh.host` | `has_user` | `host.user.name` |
| `host.user.name` | `has_password` | `host.user.password` |

This mapping is intended for one target: identical usernames on different
hosts cannot uniquely associate passwords with hosts. These facts and the
ability output contain the password; treat operation results as sensitive.

The baseline includes a follow-on **Connect with SSH credentials** ability.
It passes the related facts to `ssh-connect.sh`, which logs in and runs `id`
to verify the connection. Import the baseline to install the ability and add
it to the adversary. Recreate Caldera after changing the Compose mounts.
The red agent needs `sshpass` and `ssh`; the supplied red image includes both.
The payload trusts a new host key on first use and retains it in the agent
user's `~/.ssh/known_hosts`. Use it only within the lab.

Caldera inserts facts into shell commands, so the ability requires printable
ASCII facts without semicolons, parentheses, or leading/trailing spaces; other
values are not scheduled.
Do not configure the planner to ignore the `shell_safe_facts` requirement.
The password is present in the generated Caldera command and briefly in the
payload's process arguments; protect operation data and the agent host.

## Export and import Caldera scenarios

Export the custom scenario data, payloads, and operation settings:

```powershell
.\manager\export-configurations.ps1
```

Import the latest snapshot, or specify a snapshot folder name:

```powershell
.\manager\import-configurations.ps1
.\manager\import-configurations.ps1 -Snapshot 20261130-154839-5dc261a0
```

Caldera must be running. Import merges files, overwrites matching names, and
restarts Caldera, interrupting active operations. Payloads are restored to
the host's `manager\payloads` directory, which Caldera mounts read-only.
Operation settings are recreated as new paused operations; importing again
creates additional copies. Existing snapshots without `operations.json`
restore scenario files only. Snapshots do not include plugin files, server
credentials, or operation history. Fact sources and payloads can contain
sensitive data; exports are ignored by Git.

To copy the latest export into the Git-trackable `manager\baseline` directory,
or promote a specific snapshot:

```powershell
.\manager\promote-configuration.ps1
.\manager\promote-configuration.ps1 -Snapshot 20261130-154839-5dc261a0 -Force
```

`-Force` replaces the existing baseline, including local changes and files
absent from the selected snapshot. Promotion copies the complete export
without sanitizing it, and records empty categories so they survive a Git
checkout. **Review every file for passwords and other sensitive
data before staging or committing it.** The script does not stage or commit.

Restore a committed baseline with:

```powershell
.\manager\import-configurations.ps1 -Baseline
```

This uses the same merge, restart, and operation-template behavior as snapshot
imports.

## Check enrollment and alerts

```powershell
podman compose exec wazuh-manager /var/ossec/bin/agent_control -lc
podman compose exec wazuh-manager tail -f /var/ossec/logs/alerts/alerts.json
```

The target automatically enrolls as `linux-target`; allow time for manager
startup and enrollment. SSH is reachable from the range network as
`linux-target`, using the `lab` account and the password in `.env`.
The target forwards `/var/log/auth.log` through the Wazuh agent's default
Linux log configuration.

Stop the range with `podman compose down`. Named volumes retain enrollment,
alerts, and Caldera state. To reset them, use `podman compose down --volumes`;
this permanently removes the range's named volumes.
