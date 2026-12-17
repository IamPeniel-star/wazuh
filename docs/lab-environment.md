# Lab Environment

## Deployment profile

| Attribute | Observed configuration |
|---|---|
| Hypervisor | Oracle VirtualBox |
| Guest OS | Ubuntu 26.04.1 LTS (codename: resolute) |
| Architecture | x86_64 |
| Virtual CPUs | 2 |
| Memory | Approximately 3.7 GiB visible to the guest in the latest `free -h` capture |
| Root filesystem | 25 GB virtual filesystem; 17 GB available before Wazuh installation |
| Wazuh component | Wazuh Manager 4.14.11-1 |
| Deployment scope | Manager / analysis engine only; no Indexer or Dashboard configured |
| Test utility | `/var/ossec/bin/wazuh-logtest` |

Values are transcribed from terminal captures made during environment preparation. Disk availability is a pre-installation measurement and should not be treated as the current free-space figure.

## Installation source and integrity

The Wazuh APT repository was added using the Wazuh signing key published at:

- https://packages.wazuh.com/key/GPG-KEY-WAZUH
- https://packages.wazuh.com/4.x/apt/

APT successfully retrieved the repository Release metadata and AMD64 package index. The package metadata identified version `4.14.11-1`, with a package download size of 642 MB and an installed-size estimate of 1,244 MB.

## Operating-system compatibility note

The guest reports Ubuntu 26.04.1 LTS. The Wazuh Manager installation matrix used for this project lists supported Ubuntu releases only through 24.04. Ubuntu 26.04 is not listed. The package was installed and the manager subsequently started, but this environment must be described as an unlisted compatibility configuration. It is not evidence of vendor-supported deployment or production suitability.

## Startup behavior

The first service start exceeded the default systemd startup timeout. A systemd drop-in was added at:

`/etc/systemd/system/wazuh-manager.service.d/timeout.conf`

with:

```ini
[Service]
TimeoutStartSec=180s
TimeoutStopSec=180s
```

After reloading systemd and starting the service, `systemctl status wazuh-manager` reported `Active: active (running)` and the start command exited with status 0.

The service status capture also showed the analysis engine, API, database, log collector, monitor, modules daemon and supporting processes in the service cgroup.

## Resource observations

The latest supplied `free -h` output showed approximately 3.7 GiB total memory, 1.4 GiB used and 2.3 GiB available. The manager service status capture showed a peak memory figure of approximately 715.9 MB for that startup. These are point-in-time observations, not performance benchmarks.

## Operational boundaries

- The environment is an isolated learning VM, not a production manager.
- No Wazuh Indexer or Dashboard is part of this deployment.
- No live endpoint-agent ingestion has been demonstrated by the environment captures.
- Decoder and rule behavior documented in this project is based on actual `wazuh-logtest` output.
- The recorded configuration-validation workflow uses `wazuh-analysisd -t` before applying decoder or rule changes and restarting the manager.
