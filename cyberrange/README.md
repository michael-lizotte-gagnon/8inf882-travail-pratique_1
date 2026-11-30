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

## Export/Import abilities and adversaries
Files are stored in the caldera machine at `/usr/src/app/data/abilities` and `/usr/src/app/data/adversaries`\
To quick export current setup:

```powershell
New-Item -ItemType Directory .\caldera-export # Creates the actual local export
podman compose cp caldera:/usr/src/app/data/abilities .\caldera-export\ # Exports abilities
podman compose cp caldera:/usr/src/app/data/adversaries .\caldera-export\ # Exports adversaries
```

Then to import them locally with a pre-scaffolded setup:

```powershell
podman compose cp .\caldera-export\abilities caldera:/usr/src/app/data/
podman compose cp .\caldera-export\adversaries caldera:/usr/src/app/data/
podman compose restart caldera
```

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
