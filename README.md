# webdade-qga-rollout

Runs `Webdade-Miner-Remediation.bat /apply` in every Windows Server 2025 VM of one SolusVM 2 Compute Resource
through the QEMU Guest Agent. Python 3 standard library and `virsh` only.

`run.sh` downloads both files at the pinned tag, verifies their SHA-256 and starts
`webdade-qga-rollout.py --all-windows --power-cycle`. That powers the Windows Server 2025 VMs off
(shutdown, destroy after 150 s) and starts them again in batches of 5 every 5 minutes; the BAT runs in each
VM as soon as its guest agent answers. Linux guests, other Windows versions, VMs without an agent and VMs
that were already off are not touched.

Results: `/var/lib/webdade-qga-rollout/<bat-sha16>/summary.txt`. Re-check unfinished jobs with
`python3 /root/webdade-qga-rollout.py --resume`.

`/apply` can stop and disable IIS (restore with `/enableiis` after patching and a reboot). Nothing here reboots a VM
after the BAT has run.
